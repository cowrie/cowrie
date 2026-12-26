# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# Todo, use os.stat_result, which contains the stat 10-tuple instead of the custom object.

from __future__ import annotations

import copy
import errno
import os
import posixpath
import stat
import sys
import time
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeAlias

from twisted.logger import Logger

from cowrie.core import honeyfs
from cowrie.core.artifact import sha256_file, temp_download_path
from cowrie.core.config import CowrieConfig
from cowrie.core.resources import read_data_bytes

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from cowrie.core.events import EventLog

(
    A_NAME,
    A_TYPE,
    A_UID,
    A_GID,
    A_SIZE,
    A_MODE,
    A_CTIME,
    A_CONTENTS,
    A_TARGET,
    A_REALFILE,
) = list(range(0, 10))
T_LINK, T_DIR, T_FILE, T_BLK, T_CHR, T_SOCK, T_FIFO = list(range(0, 7))

# A filesystem entry: the positional 10-field list indexed by the A_* constants
# above — [name, type, uid, gid, size, mode, ctime, contents, target, realfile].
# contents is a list of child Nodes for a directory, or bytes for a file.
Node: TypeAlias = list[Any]


SPECIAL_PATHS: list[str] = ["/sys", "/proc", "/dev/pts"]


def _entries(entry: Node) -> Iterator[Node]:
    """entry and every entry under it, without following links."""
    pending = [entry]
    while pending:
        node = pending.pop()
        yield node
        if node[A_TYPE] == T_DIR:
            pending.extend(node[A_CONTENTS])


class _PrivateNode(list[Any]):
    """An entry copied out of the shared tree for one session. The type is the
    mark: any other entry may still be shared, and must not be changed."""

    __slots__ = ()


def _private_copy(node: Node) -> _PrivateNode:
    """A copy of one entry. A directory gets its own list of children; the
    children themselves stay shared."""
    copied = _PrivateNode(node)
    if isinstance(copied[A_CONTENTS], list):
        copied[A_CONTENTS] = copied[A_CONTENTS][:]
    return copied


def _quota_exceeded(path: str) -> OSError:
    # Linux's wording, whatever system cowrie runs on.
    return OSError(errno.EDQUOT, "Disk quota exceeded", path)


class _statobj:
    """
    Transform a tuple into a stat object
    """

    def __init__(
        self,
        st_mode: int,
        st_ino: int,
        st_dev: int,
        st_nlink: int,
        st_uid: int,
        st_gid: int,
        st_size: int,
        st_atime: float,
        st_mtime: float,
        st_ctime: float,
    ) -> None:
        self.st_mode: int = st_mode
        self.st_ino: int = st_ino
        self.st_dev: int = st_dev
        self.st_nlink: int = st_nlink
        self.st_uid: int = st_uid
        self.st_gid: int = st_gid
        self.st_size: int = st_size
        self.st_atime: float = st_atime
        self.st_mtime: float = st_mtime
        self.st_ctime: float = st_ctime


class TooManyLevels(Exception):
    """
    62 ELOOP Too many levels of symbolic links.  A path name lookup involved more than 8 symbolic links.
    raise OSError(errno.ELOOP, os.strerror(errno.ENOENT))
    """


class FileNotFound(Exception):
    """
    raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
    """


class PermissionDenied(Exception):
    """
    Our implementation is rather naive for now

    * TODO: Top-level /proc should return 'no such file' not 'permission
            denied'. However this seems to vary based on kernel version.

    $ sudo touch /sys/.nippon
    touch: cannot touch '/sys/.nippon': Permission denied
    $ sudo touch /proc/test
    touch: cannot touch '/proc/test': No such file or directory
    $ sudo touch /dev/pts/test
    touch: cannot touch '/dev/pts/test': Permission denied
    $ sudo touch /proc/sys/fs/binfmt_misc/.nippon
    touch: cannot touch '/proc/sys/fs/binfmt_misc/.nippon': Permission denied
    $ sudo touch /sys/fs/fuse/connections/.nippon
    touch: cannot touch '/sys/fs/fuse/connections/.nippon': Permission denied
    """


class HoneyPotFilesystem:
    _log = Logger()

    # The session's event emitter, bound by the SFTP adapter; file writes
    # reaching close() only arrive through SFTP.
    events: EventLog

    # The most entries one connection may add, so that it cannot grow the
    # tree, and the memory it takes, without end.
    MAX_NEW_ENTRIES: int = 10_000

    def __init__(self, arch: str, home: str) -> None:
        try:
            # Shared with every other session. _private_entry() copies the
            # entries this session changes, and only those.
            self.fs: Node = honeyfs.get_tree()
        except Exception:
            self._log.failure("ERROR: Failed to load filesystem")
            sys.exit(2)

        # Keep track of arch so we can return appropriate binary
        self.arch: str = arch
        self.home: str = home

        # Keep track of open file descriptors
        self.tempfiles: dict[int, str] = {}
        self.filenames: dict[int, str] = {}

        # The entries this connection has added: files, directories and the
        # entries of copied trees. It may add MAX_NEW_ENTRIES.
        self.newcount: int = 0

        # Real files this connection created to hold what it writes, each
        # mapped to the emulated path it was written to. Only these are
        # written in place; at logout they are stored by hash.
        self.backing_files: dict[str, str] = {}

        # Backing files that cp has given to more than one entry. A write
        # to any of those entries starts a new backing file instead.
        self.shared_backing_files: set[str] = set()

        # Files whose contents are generated when read, like a kernel's /proc
        # entries: path -> function returning the current contents.
        self.generated_files: dict[str, Callable[[], bytes]] = {}

        # If the operator has set contents_path, walk it and mark
        # A_REALFILE on matching pickle entries so file_contents reads
        # from disk. When unset (the default), every file is served from
        # the pickle's A_CONTENTS bytes.
        contents_path = CowrieConfig.get("honeypot", "contents_path", fallback="")
        if contents_path:
            try:
                self.init_honeyfs(contents_path)
            except Exception as e:
                self._log.info("Failed to load honeyfs {error!r}", error=e)

    def _private_entry(self, path: str, follow_symlinks: bool = True) -> Node | None:
        """The entry at path, for changing it.

        Every mutating method gets the entry it changes here. The entry and
        the directories above it are copied unless this session already has
        its own, so the change lands on a private copy and the shared tree
        stays pristine for other sessions. An entry getfile() returned
        earlier may be the shared one: never change that.
        """
        return self._walk(path, follow_symlinks, private=True)

    def _private_children(self, path: str) -> Node:
        """get_path() for changing the directory at path."""
        node = self._private_entry(path)
        if node is None:
            raise FileNotFound
        return node[A_CONTENTS]  # type: ignore[no-any-return]

    def init_honeyfs(self, honeyfs_path: str) -> None:
        """
        Explore the honeyfs at 'honeyfs_path' and set all A_REALFILE attributes on
        the virtual filesystem.
        """
        for path, _directories, filenames in os.walk(honeyfs_path):
            for filename in filenames:
                realfile_path: str = os.path.join(path, filename)
                virtual_path: str = "/" + os.path.relpath(realfile_path, honeyfs_path)

                f: Node | None = self.getfile(virtual_path, follow_symlinks=False)
                if f and f[A_TYPE] == T_FILE:
                    self.update_realfile(virtual_path, realfile_path)

    def resolve_path(self, pathspec: str, cwd: str) -> str:
        """
        This function does not need to be in this class, it has no dependencies
        """
        cwdpieces: list[str] = []

        # If a path within home directory is specified, convert it to an absolute path
        if pathspec.startswith("~/"):
            path = self.home + pathspec[1:]
        else:
            path = pathspec

        pieces = path.rstrip("/").split("/")

        if path.startswith("/"):
            cwdpieces = []
        else:
            cwdpieces = [x for x in cwd.split("/") if len(x)]

        while 1:
            if not pieces:
                break
            piece = pieces.pop(0)
            if piece == "..":
                if cwdpieces:
                    cwdpieces.pop()
                continue
            if piece in (".", ""):
                continue
            cwdpieces.append(piece)

        return "/{}".format("/".join(cwdpieces))

    def get_path(self, path: str, follow_symlinks: bool = True) -> Node:
        """
        This returns the children of the directory node at path. Raises
        FileNotFound if the path does not resolve.
        """
        node = self.getfile(path, follow_symlinks=follow_symlinks)
        if node is None:
            raise FileNotFound
        return node[A_CONTENTS]  # type: ignore[no-any-return]

    def exists(self, path: str) -> bool:
        """
        Return True if path refers to an existing path.
        Returns False for broken symbolic links.
        """
        f: Node | None = self.getfile(path, follow_symlinks=True)
        if f is not None:
            return True
        return False

    def lexists(self, path: str) -> bool:
        """
        Return True if path refers to an existing path.
        Returns True for broken symbolic links.
        """
        f: Node | None = self.getfile(path, follow_symlinks=False)
        if f is not None:
            return True
        return False

    def backing_file_paths(self) -> dict[str, str]:
        """Map each of this connection's backing files to the emulated path
        that holds it now. A file deleted from the tree keeps the path it
        was written to."""
        paths = dict(self.backing_files)
        if not paths:
            return paths
        stack: list[tuple[str, Node]] = [("", self.fs)]
        while stack:
            dirpath, directory = stack.pop()
            for entry in directory[A_CONTENTS]:
                path = f"{dirpath}/{entry[A_NAME]}"
                if entry[A_TYPE] == T_DIR:
                    stack.append((path, entry))
                elif entry[A_REALFILE] in self.backing_files:
                    paths[entry[A_REALFILE]] = path
        return paths

    def update_realfile(self, path: str, realfile: str) -> None:
        """Serve the file at path from realfile, unless it has a real file."""
        f: Node | None = self._private_entry(path)
        if f is None:
            return
        if (
            not f[A_REALFILE]
            and os.path.exists(realfile)
            and not os.path.islink(realfile)
            and os.path.isfile(realfile)
            and f[A_SIZE] < 25000000
        ):
            f[A_REALFILE] = realfile

    def getfile(self, path: str, follow_symlinks: bool = True) -> Node | None:
        """
        This returns the Cowrie file system object for a path. It is for
        reading only: other sessions may share it.
        """
        return self._walk(path, follow_symlinks, private=False)

    def _walk(self, path: str, follow_symlinks: bool, private: bool) -> Node | None:
        """Resolve path to its entry. With private, every entry passed on the
        way, and the one returned, is this session's own copy."""
        if private and not isinstance(self.fs, _PrivateNode):
            self.fs = _private_copy(self.fs)
        if path == "/":
            return self.fs
        pieces: list[str] = [piece for piece in path.strip("/").split("/") if piece]
        cwd: str = ""
        p: Node | None = self.fs
        for piece in pieces:
            if not isinstance(p, list) or not isinstance(p[A_CONTENTS], list):
                # missing, or an attempt to descend into a non-directory
                return None
            if piece not in [x[A_NAME] for x in p[A_CONTENTS]]:
                return None
            children: list[Node] = p[A_CONTENTS]
            for i, x in enumerate(children):
                if x[A_NAME] == piece:
                    if piece == pieces[-1] and not follow_symlinks:
                        p = self._child(children, i, private)
                    elif x[A_TYPE] == T_LINK:
                        if not x[A_TARGET]:
                            # Empty target (e.g. a /proc/<pid>/cwd link
                            # captured with no destination): a broken link.
                            return None
                        if x[A_TARGET][0] == "/":
                            # Absolute link
                            fileobj = self._walk(x[A_TARGET], follow_symlinks, private)
                        else:
                            # Relative link
                            fileobj = self._walk(
                                "/".join((cwd, x[A_TARGET])),
                                follow_symlinks,
                                private,
                            )
                        if not fileobj:
                            # Broken link
                            return None
                        p = fileobj
                    else:
                        p = self._child(children, i, private)
            # cwd = '/'.join((cwd, piece))
        return p

    @staticmethod
    def _child(children: list[Node], i: int, private: bool) -> Node:
        """The entry at index i of a directory's children. With private, the
        directory must be this session's own; a shared child is replaced in
        it by a copy first."""
        if private and not isinstance(children[i], _PrivateNode):
            children[i] = _private_copy(children[i])
        return children[i]

    def file_contents(self, target: str) -> bytes:
        """
        Retrieve the content of a file in the honeyfs
        It follows links.
        It retrieves the content in this order
        1) if there's honeyfs, (A_REALFILE)
        2) built-in contents (A_CONTENTS) from the pickle file
        3) a generic binary header
        """
        path: str = self.resolve_path(target, posixpath.dirname(target))
        if not path or not self.exists(path):
            raise FileNotFound
        f: Node | None = self.getfile(path)
        if f is None:
            raise FileNotFound
        if f[A_TYPE] == T_DIR:
            raise IsADirectoryError
        if path in self.generated_files:
            return self.generated_files[path]()
        if f[A_TYPE] == T_FILE and f[A_REALFILE]:
            return Path(f[A_REALFILE]).read_bytes()
        if f[A_TYPE] == T_FILE and isinstance(f[A_CONTENTS], bytes):
            return bytes(f[A_CONTENTS])
        if f[A_TYPE] == T_FILE and f[A_SIZE] == 0:
            # Zero-byte file lacking A_REALFILE backing: probably empty.
            # (The exceptions to this are some system files in /proc and /sys,
            # but it's likely better to return nothing than suspiciously fail.)
            return b""
        if f[A_TYPE] == T_FILE and f[A_MODE] & stat.S_IXUSR:
            return read_data_bytes("arch", self.arch)
        return b""

    def link_entry(self, entry: Node, dirpath: str) -> None:
        """Insert entry into the directory at dirpath, replacing any existing
        entry with the same name so a directory never holds two entries under
        one name.

        The caller owns entry: it must not still be linked elsewhere in the
        tree (move callers unlink_entry it from its old parent first).
        """
        directory = self._private_children(dirpath)
        name = entry[A_NAME]
        for existing in [x for x in directory if x[A_NAME] == name]:
            directory.remove(existing)
        directory.append(entry)

    def copy_entry(self, entry: Node, dirpath: str, name: str) -> None:
        """Put a copy of entry, and of everything under it, into the
        directory at dirpath under name. Every entry copied counts towards
        MAX_NEW_ENTRIES; a copy that would pass it raises OSError(EDQUOT)
        and adds nothing."""
        entries = sum(1 for _ in _entries(entry))
        if not self._has_room(entries):
            raise _quota_exceeded(posixpath.join(dirpath, name))
        copied = copy.deepcopy(entry)
        copied[A_NAME] = name
        self.link_entry(copied, dirpath)
        self.newcount += entries
        self.shared_backing_files.update(
            node[A_REALFILE]
            for node in _entries(copied)
            if node[A_REALFILE] in self.backing_files
        )

    def writes_in_place(self, realfile: str | None) -> bool:
        """Whether a write may change the backing file realfile in place:
        only one this connection created, and that no copy shares."""
        return (
            realfile in self.backing_files and realfile not in self.shared_backing_files
        )

    def _has_room(self, entries: int) -> bool:
        """Whether this connection may add entries more entries."""
        return self.newcount + entries <= self.MAX_NEW_ENTRIES

    def unlink_entry(self, entry: Node, dirpath: str) -> None:
        """Remove entry from the directory at dirpath."""
        self._private_children(dirpath).remove(entry)

    def mkfile(
        self,
        path: str,
        uid: int,
        gid: int,
        size: int,
        mode: int,
        ctime: float | None = None,
    ) -> bool:
        if not self._has_room(1):
            return False
        if ctime is None:
            ctime = time.time()
        _path: str = posixpath.dirname(path)

        if any([_path.startswith(_p) for _p in SPECIAL_PATHS]):
            raise PermissionDenied

        _dir = self._private_children(_path)
        if not self.isdir(_path):
            raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
        outfile: str = posixpath.basename(path)
        if outfile in [x[A_NAME] for x in _dir]:
            _dir.remove(next(x for x in _dir if x[A_NAME] == outfile))
        _dir.append([outfile, T_FILE, uid, gid, size, mode, ctime, [], None, None])
        self.newcount += 1
        return True

    def mkdir(
        self,
        path: str,
        uid: int,
        gid: int,
        size: int,
        mode: int,
        ctime: float | None = None,
    ) -> None:
        if not self._has_room(1):
            raise _quota_exceeded(path)
        if ctime is None:
            ctime = time.time()
        if not path.strip("/"):
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), path)
        parent = posixpath.dirname(path.strip("/"))
        try:
            directory = self._private_children(parent)
        except (IndexError, FileNotFound):
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), path) from None
        if not self.isdir(parent):
            raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), path)
        directory.append(
            [
                posixpath.basename(path),
                T_DIR,
                uid,
                gid,
                size,
                mode,
                ctime,
                [],
                None,
                None,
            ]
        )
        self.newcount += 1

    def is_executable(self, path: str, uid: int, gid: int) -> bool:
        """
        Return True if the user uid/gid may execute the file at path, picking
        the owner, group or other execute bit the way the kernel does. Root may
        execute any file that has at least one execute bit set.
        """
        f: Node | None = self.getfile(path)
        if f is None:
            return False
        mode = f[A_MODE]
        if uid == 0:
            return bool(mode & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))
        if f[A_UID] == uid:
            return bool(mode & stat.S_IXUSR)
        if f[A_GID] == gid:
            return bool(mode & stat.S_IXGRP)
        return bool(mode & stat.S_IXOTH)

    def isfile(self, path: str) -> bool:
        """
        Return True if path is an existing regular file. This follows symbolic
        links, so both islink() and isfile() can be true for the same path.
        """
        try:
            f: Node | None = self.getfile(path)
        except Exception:
            return False
        if f is None:
            return False
        if f[A_TYPE] == T_FILE:
            return True
        return False

    def islink(self, path: str) -> bool:
        """
        Return True if path refers to a directory entry that is a symbolic
        link.
        """
        try:
            f: Node | None = self.getfile(path, follow_symlinks=False)
        except Exception:
            return False
        if f is None:
            return False
        if f[A_TYPE] == T_LINK:
            return True
        return False

    def isdir(self, path: str) -> bool:
        """
        Return True if path is an existing directory.
        This follows symbolic links, so both islink() and isdir() can be true for the same path.
        """
        if path == "/":
            return True
        try:
            directory = self.getfile(path)
        except Exception:
            directory = None
        if directory is None:
            return False
        if directory[A_TYPE] == T_DIR:
            return True
        return False

    # Below additions for SFTP support, try to keep functions here similar to os.*

    def open(self, filename: str, openFlags: int, mode: int) -> int | None:
        """
        #log.msg("fs.open %s" % filename)

        #if (openFlags & os.O_APPEND == os.O_APPEND):
        #    log.msg("fs.open append")

        #if (openFlags & os.O_CREAT == os.O_CREAT):
        #    log.msg("fs.open creat")

        #if (openFlags & os.O_TRUNC == os.O_TRUNC):
        #    log.msg("fs.open trunc")

        #if (openFlags & os.O_EXCL == os.O_EXCL):
        #    log.msg("fs.open excl")

        # treat O_RDWR same as O_WRONLY
        """
        if openFlags & os.O_WRONLY == os.O_WRONLY or openFlags & os.O_RDWR == os.O_RDWR:
            # strip executable bit
            hostmode: int = mode & ~(111)
            hostfile: str = temp_download_path("sftp")
            self.mkfile(filename, 0, 0, 0, stat.S_IFREG | mode)
            fd = os.open(hostfile, openFlags, hostmode)
            # The file gets its contents at close(), once they are stored
            # under their hash. Pointing it at the temporary file here would
            # keep it there: update_realfile() fills in only an empty entry,
            # and the temporary file is renamed or removed at close().
            self.tempfiles[fd] = hostfile
            self.filenames[fd] = filename
            return fd

        # TODO: throw exception
        if openFlags & os.O_RDONLY == os.O_RDONLY:
            return None

        # TODO: throw exception
        return None

    def read(self, fd: int, n: int) -> bytes:
        # this should not be called, we intercept at readChunk
        raise NotImplementedError

    def write(self, fd: int, string: bytes) -> int:
        return os.write(fd, string)

    def close(self, fd: int) -> None:
        if not fd:
            return
        # Close the descriptor before renaming or removing the temp file.
        # POSIX allows both while a handle is still open, but Windows refuses
        # them with PermissionError, which ends the upload.
        os.close(fd)
        shasum: str = sha256_file(self.tempfiles[fd])
        shasumfile: str = CowrieConfig.get("honeypot", "download_path") + "/" + shasum
        if os.path.exists(shasumfile):
            os.remove(self.tempfiles[fd])
        else:
            os.rename(self.tempfiles[fd], shasumfile)
        self.update_realfile(self.filenames[fd], shasumfile)
        self.events.dispatch(
            "cowrie.session.file_upload",
            'SFTP Uploaded file "%(filename)s" to %(outfile)s',
            filename=posixpath.basename(self.filenames[fd]),
            outfile=shasumfile,
            shasum=shasum,
        )
        del self.tempfiles[fd]
        del self.filenames[fd]

    def lseek(self, fd: int, offset: int, whence: int) -> int:
        if not fd:
            return True
        return os.lseek(fd, offset, whence)

    def mkdir2(self, path: str) -> None:
        """
        FIXME mkdir() name conflicts with existing mkdir
        """
        directory: Node | None = self.getfile(path)
        if directory:
            raise OSError(errno.EEXIST, os.strerror(errno.EEXIST), path)
        self.mkdir(path, 0, 0, 4096, 16877)

    def rmdir(self, path: str) -> bool:
        p: str = path.rstrip("/")
        name: str = posixpath.basename(p)
        parent: str = posixpath.dirname(p)
        directory: Node | None = self.getfile(p, follow_symlinks=False)
        if not directory:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT), p)
        if directory[A_TYPE] != T_DIR:
            raise OSError(errno.ENOTDIR, os.strerror(errno.ENOTDIR), p)
        if len(self.get_path(p)) > 0:
            raise OSError(errno.ENOTEMPTY, os.strerror(errno.ENOTEMPTY), p)
        pdir = self._private_children(parent)
        for i in pdir[:]:
            if i[A_NAME] == name:
                pdir.remove(i)
                return True
        return False

    def utime(self, path: str, _atime: float, mtime: float) -> None:
        p: Node | None = self._private_entry(path)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        p[A_CTIME] = mtime

    def chmod(self, path: str, perm: int) -> None:
        p: Node | None = self._private_entry(path)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        p[A_MODE] = stat.S_IFMT(p[A_MODE]) | perm

    def chown(self, path: str, uid: int, gid: int) -> None:
        p: Node | None = self._private_entry(path)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        if uid != -1:
            p[A_UID] = uid
        if gid != -1:
            p[A_GID] = gid

    def remove(self, path: str) -> None:
        p: Node | None = self.getfile(path, follow_symlinks=False)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        self.unlink_entry(p, posixpath.dirname(path))

    def readlink(self, path: str) -> str:
        p: Node | None = self.getfile(path, follow_symlinks=False)
        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        if not p[A_MODE] & stat.S_IFLNK:
            raise OSError
        return p[A_TARGET]  # type: ignore[no-any-return]

    def symlink(self, targetPath: str, linkPath: str) -> None:
        raise NotImplementedError

    def rename(self, oldpath: str, newpath: str) -> None:
        """Move oldpath to newpath, replacing newpath if it already exists —
        the rename(2) semantics real mv(1) and the SFTP client rely on.
        """
        old: Node | None = self._private_entry(oldpath, follow_symlinks=False)
        if not old:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))
        self.unlink_entry(old, posixpath.dirname(oldpath))
        old[A_NAME] = posixpath.basename(newpath)
        self.link_entry(old, posixpath.dirname(newpath))

    def listdir(self, path: str) -> list[str]:
        names: list[str] = [x[A_NAME] for x in self.get_path(path)]
        return names

    def lstat(self, path: str) -> _statobj:
        return self.stat(path, follow_symlinks=False)

    def stat(self, path: str, follow_symlinks: bool = True) -> _statobj:
        p: Node | None
        if path == "/":
            p = ["/", T_DIR, 0, 0, 4096, 16877, time.time(), [], None, None]
        else:
            p = self.getfile(path, follow_symlinks=follow_symlinks)

        if not p:
            raise OSError(errno.ENOENT, os.strerror(errno.ENOENT))

        return _statobj(
            p[A_MODE],
            0,
            0,
            1,
            p[A_UID],
            p[A_GID],
            p[A_SIZE],
            p[A_CTIME],
            p[A_CTIME],
            p[A_CTIME],
        )

    def realpath(self, path: str) -> str:
        return path

    def update_size(self, filename: str, size: int) -> None:
        f: Node | None = self._private_entry(filename)
        if not f:
            return
        if f[A_TYPE] != T_FILE:
            return
        f[A_SIZE] = size
