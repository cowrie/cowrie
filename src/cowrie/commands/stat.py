# SPDX-FileCopyrightText: 2027 sewmo
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The stat command: prints the size, type, permissions, owner and
# ABOUTME: times of a file, as GNU coreutils 9.1 does.

from __future__ import annotations

import errno
import getopt
import math
import os
import posixpath
import re
import stat
import time
import zlib

from cowrie.commands.readlink import _quoted
from cowrie.shell import fs, procfs
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pwd import Group, Passwd

commands: dict[str, type[HoneyPotCommand]] = {}

TRY_HELP = "Try 'stat --help' for more information.\n"

HELP = """Usage: stat [OPTION]... FILE...
Display file or file system status.

Mandatory arguments to long options are mandatory for short options too.
  -L, --dereference     follow links
  -c  --format=FORMAT   use the specified FORMAT instead of the default;
                          output a newline after each use of FORMAT
      --help     display this help and exit
      --version  output version information and exit

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/stat>
or available locally via: info '(coreutils) stat invocation'
"""

VERSION = """stat (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Michael Meskes.
"""

LONG_OPTIONS = ("dereference", "format=", "help", "version")
MAX_LINKS = 40
MAX_FORMAT_WIDTH = 64
FORMAT_DIRECTIVE = re.compile(r"%([-0]*)(\d*)(Hd|Ld|Hr|Lr|.)")

# For each type of entry, its bits in st_mode and the name stat gives it
FILE_TYPES = {
    fs.T_LINK: (stat.S_IFLNK, "symbolic link"),
    fs.T_DIR: (stat.S_IFDIR, "directory"),
    fs.T_FILE: (stat.S_IFREG, "regular file"),
    fs.T_BLK: (stat.S_IFBLK, "block special file"),
    fs.T_CHR: (stat.S_IFCHR, "character special file"),
    fs.T_SOCK: (stat.S_IFSOCK, "socket"),
    fs.T_FIFO: (stat.S_IFIFO, "fifo"),
}

# The device number of each filesystem that is not on the disk
DEVICES = {"/dev": (0, 6), "/sys": (0, 22), "/proc": (0, 23), "/run": (0, 25)}

# The device type of each special file
SPECIAL_FILES = {
    "/dev/null": (1, 3),
    "/dev/zero": (1, 5),
    "/dev/full": (1, 7),
    "/dev/random": (1, 8),
    "/dev/urandom": (1, 9),
    "/dev/tty": (5, 0),
    "/dev/pts/ptmx": (5, 2),
}


def _error(code: int) -> OSError:
    return OSError(code, os.strerror(code))


def _child(directory: fs.Node, name: str) -> fs.Node | None:
    if directory[fs.A_TYPE] != fs.T_DIR:
        return None
    return next(
        (entry for entry in directory[fs.A_CONTENTS] if entry[fs.A_NAME] == name), None
    )


def _timestamp(when: float) -> str:
    """when as stat prints it. Always in UTC, as date does: the local time
    would give away the timezone of the real host."""
    seconds = math.floor(when)
    nanoseconds = int((when - seconds) * 1_000_000_000)
    return time.strftime(
        f"%Y-%m-%d %H:%M:%S.{nanoseconds:09d} +0000", time.gmtime(seconds)
    )


def _mode_and_type(node: fs.Node) -> tuple[int, str]:
    """The mode of node with the bits for its type, and the name of that type."""
    format_bits, type_name = FILE_TYPES[node[fs.A_TYPE]]
    if node[fs.A_TYPE] == fs.T_FILE and _size(node) == 0:
        type_name = "regular empty file"
    # Some commands store a mode without the bits for the type
    return format_bits | stat.S_IMODE(node[fs.A_MODE]), type_name


def _links(node: fs.Node) -> int:
    """How many names point to node."""
    cnt = 2
    if node[fs.A_TYPE] != fs.T_DIR:
        return 1
    for i in node[fs.A_CONTENTS]:
        if i[fs.A_TYPE] == fs.T_DIR:
            cnt += 1
    return cnt


def _size(node: fs.Node) -> int:
    """The size of node in bytes. The filesystem stores 0 for the root."""
    if node[fs.A_NAME] == "/":
        return 4096
    size: int = node[fs.A_SIZE]
    return size


def _blocks(node: fs.Node) -> int:
    """How many 512-byte blocks node takes up on disk."""
    if node[fs.A_TYPE] not in (fs.T_DIR, fs.T_FILE):
        return 0
    size: int = _size(node)
    return math.ceil(size / 4096) * 8


def _display_name(path: str, node: fs.Node) -> str:
    if node[fs.A_TYPE] == fs.T_LINK:
        return f"{path} -> {node[fs.A_TARGET] or ''}"
    return path


def _device_type(canonical: str, node: fs.Node) -> tuple[int, int] | None:
    if node[fs.A_TYPE] not in (fs.T_CHR, fs.T_BLK):
        return None
    return SPECIAL_FILES.get(canonical, (0, 0))


class Command_stat(HoneyPotCommand):
    """
    stat FILE...
    """

    def call(self) -> None:
        """Where the program starts. Hands each name in turn to lookup(). If that
        raises an error, prints it and sets the exit code to 1, then moves on."""

        self._passwd: Passwd | None = None
        self._group: Group | None = None
        fmt = None
        dereference = False
        try:
            opts, files = getopt.gnu_getopt(self.args, "Lc:", list(LONG_OPTIONS))
        except getopt.GetoptError as err:
            self.errorWrite(f"stat: {self._describe_getopt(err)}\n{TRY_HELP}")
            self.exit_code = 1
            return

        for name, value in opts:
            if name == "--help":
                self.write(HELP)
                return
            if name == "--version":
                self.write(VERSION)
                return
            if name in ("-L", "--dereference"):
                dereference = True
            elif name in ("-c", "--format"):
                fmt = value

        if not files:
            self.errorWrite(f"stat: missing operand\n{TRY_HELP}")
            self.exit_code = 1
            return

        for path in files:
            try:
                canonical, node = self.lookup(path, dereference=dereference)
            except OSError as err:
                name = _quoted(path)
                if name == path:
                    # Messages quote every name, also one a shell would not need to
                    name = f"'{path}'"
                self.errorWrite(f"stat: cannot statx {name}: {err.strerror}\n")
                self.exit_code = 1
            else:
                if fmt is None:
                    self.write(self.describe(path, canonical, node))
                else:
                    self.write(self.format_output(fmt, path, canonical, node) + "\n")

    @staticmethod
    def _describe_getopt(err: getopt.GetoptError) -> str:
        long_option = err.msg.startswith("option --")
        if err.msg.endswith("requires argument"):
            if long_option:
                return f"option '--{err.opt}' requires an argument"
            return f"option requires an argument -- '{err.opt}'"
        if err.msg.endswith("must not have an argument"):
            return f"option '--{err.opt}' doesn't allow an argument"
        if "not a unique prefix" in err.msg:
            return f"option '--{err.opt}' is ambiguous"
        if long_option:
            return f"unrecognized option '--{err.opt}'"
        return f"invalid option -- '{err.opt}'"

    def _user_name(self, uid: int) -> str:
        if self._passwd is None:
            self._passwd = Passwd()
        try:
            return str(self._passwd.getpwuid(uid)["pw_name"])
        except KeyError:
            return "UNKNOWN"

    def _group_name(self, gid: int) -> str:
        if self._group is None:
            self._group = Group()
        try:
            return str(self._group.getgrgid(gid)["gr_name"])
        except KeyError:
            return "UNKNOWN"

    def lookup(self, path: str, *, dereference: bool = False) -> tuple[str, fs.Node]:
        """Walk path components safely with a symlink-hop limit, returning
        ``(canonical_path, node)`` without lexical ``..`` collapse or ``~/``
        expansion."""
        if not path:
            raise _error(errno.ENOENT)
        root = self.fs.getfile("/")
        if root is None:
            raise _error(errno.ENOENT)

        must_be_dir = path.endswith("/") or posixpath.basename(path) in (".", "..")
        if path.startswith("/"):
            parts = path.split("/")
        else:
            parts = [p for p in self.cwd.split("/") if p] + path.split("/")

        pending = parts[::-1]
        names: list[str] = []
        nodes: list[fs.Node] = [root]
        links = 0
        while pending:
            part = pending.pop()
            if part in ("", "."):
                if nodes[-1][fs.A_TYPE] != fs.T_DIR:
                    raise _error(errno.ENOTDIR)
                continue
            if part == "..":
                if nodes[-1][fs.A_TYPE] != fs.T_DIR:
                    raise _error(errno.ENOTDIR)
                if names:
                    names.pop()
                    nodes.pop()
                continue
            if nodes[-1][fs.A_TYPE] != fs.T_DIR:
                raise _error(errno.ENOTDIR)
            child = _child(nodes[-1], part)
            if child is None:
                raise _error(errno.ENOENT)
            is_last = not pending
            if child[fs.A_TYPE] == fs.T_LINK and (not is_last or dereference):
                target = child[fs.A_TARGET]
                if not target:
                    raise _error(errno.ENOENT)
                if links >= MAX_LINKS:
                    raise _error(errno.ELOOP)
                links += 1
                if target.startswith("/"):
                    names.clear()
                    del nodes[1:]
                pending.extend(target.split("/")[::-1])
                continue
            names.append(part)
            nodes.append(child)

        node = nodes[-1]
        if must_be_dir and node[fs.A_TYPE] != fs.T_DIR:
            raise _error(errno.ENOTDIR)
        return "/" + "/".join(names), node

    def describe(self, path: str, canonical: str, node: fs.Node) -> str:
        """Returns the 8 normal stat lines as one string: name, size, type,
        permissions, owner and times."""
        mode, type_name = _mode_and_type(node)
        size = _size(node)
        name = _display_name(path, node)
        uid, gid = node[fs.A_UID], node[fs.A_GID]
        # The filesystem keeps one time for each entry
        when = _timestamp(node[fs.A_CTIME])
        inode = self.inode(canonical)
        major, minor = self.device(canonical)
        links = _links(node)
        blocks = _blocks(node)
        device_type = ""
        dev_nums = _device_type(canonical, node)
        if dev_nums is not None:
            type_major, type_minor = dev_nums
            device_type = f"     Device type: {type_major},{type_minor}"
        return (
            f"  File: {name}\n"
            f"  Size: {size:<10}\tBlocks: {blocks:<10} IO Block: {4096:<6} {type_name}\n"
            f"Device: {major},{minor}\tInode: {inode:<10}  Links: {links}{device_type}\n"
            f"Access: ({stat.S_IMODE(mode):04o}/{stat.filemode(mode)})"
            f"  Uid: ({uid:>5}/{self._user_name(uid):>8})"
            f"   Gid: ({gid:>5}/{self._group_name(gid):>8})\n"
            f"Access: {when}\n"
            f"Modify: {when}\n"
            f"Change: {when}\n"
            f" Birth: {when}\n"
        )

    def format_output(self, fmt: str, path: str, canonical: str, node: fs.Node) -> str:
        """Returns what stat -c prints: fmt with its % codes filled in."""
        mode, type_name = _mode_and_type(node)
        # The filesystem keeps one time for each entry
        when = _timestamp(node[fs.A_CTIME])
        seconds = str(math.floor(node[fs.A_CTIME]))
        major, minor = self.device(canonical)
        type_major, type_minor = _device_type(canonical, node) or (0, 0)
        values = {
            "n": path,
            "N": _display_name(path, node),
            "s": str(_size(node)),
            "a": f"{stat.S_IMODE(mode):o}",
            "A": stat.filemode(mode),
            "f": f"{mode:x}",
            "F": type_name,
            "u": str(node[fs.A_UID]),
            "g": str(node[fs.A_GID]),
            "x": when,
            "y": when,
            "z": when,
            "w": when,
            "X": seconds,
            "Y": seconds,
            "Z": seconds,
            "W": seconds,
            "o": "4096",
            "B": "512",
            "i": str(self.inode(canonical)),
            "h": str(_links(node)),
            "b": str(_blocks(node)),
            "d": str(major * 256 + minor),
            "D": f"{major * 256 + minor:x}",
            "Hd": str(major),
            "Ld": str(minor),
            "t": f"{type_major:x}",
            "T": f"{type_minor:x}",
            "Hr": str(type_major),
            "Lr": str(type_minor),
        }
        parts: list[str] = []
        i = 0
        while i < len(fmt):
            if fmt[i] != "%" or i + 1 >= len(fmt):
                parts.append(fmt[i])
                i += 1
                continue
            if fmt[i + 1] == "%":
                parts.append("%")
                i += 2
                continue
            match = FORMAT_DIRECTIVE.match(fmt, i)
            if match is None:
                parts.append(fmt[i])
                i += 1
                continue
            flags, width_str, code = match.groups()
            i = match.end()
            if code == "U":
                rendered: str | None = self._user_name(node[fs.A_UID])
            elif code == "G":
                rendered = self._group_name(node[fs.A_GID])
            else:
                rendered = values.get(code)
            if rendered is None:
                parts.append("?")
                continue
            if width_str:
                width = min(int(width_str), MAX_FORMAT_WIDTH)
                if "-" in flags:
                    rendered = rendered.ljust(width)
                elif "0" in flags:
                    rendered = rendered.zfill(width)
                else:
                    rendered = rendered.rjust(width)
            parts.append(rendered)
        return "".join(parts)

    def inode(self, canonical: str) -> int:
        """Returns a simulated, believable inode number, always the same for the same path."""
        if canonical == "/":
            return 2
        return 12 + zlib.crc32(canonical.encode()) % 2621428

    def device(self, canonical: str) -> tuple[int, int]:
        """The major and minor number of the disk path is on."""
        for mount, numbers in DEVICES.items():
            # If canonical is mount itself, or is inside it, return numbers
            if canonical == mount or canonical.startswith(mount + "/"):
                return numbers

        if procfs.root_device(self.fs) == "/dev/vda1":
            return 254, 1
        return 8, 1


commands["/usr/bin/stat"] = Command_stat
commands["stat"] = Command_stat
