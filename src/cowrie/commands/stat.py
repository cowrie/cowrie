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
import stat
import time
import zlib

from cowrie.commands.readlink import _quoted
from cowrie.shell import fs, procfs
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pwd import Group, Passwd

commands: dict[str, type[HoneyPotCommand]] = {}

TRY_HELP = "Try 'stat --help' for more information.\n"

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


def _user_name(uid: int) -> str:
    try:
        return str(Passwd().getpwuid(uid)["pw_name"])
    except KeyError:
        return "UNKNOWN"


def _group_name(gid: int) -> str:
    try:
        return str(Group().getgrgid(gid)["gr_name"])
    except KeyError:
        return "UNKNOWN"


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


class Command_stat(HoneyPotCommand):
    """
    stat FILE...
    """

    def call(self) -> None:
        """Where the program starts. Hands each name in turn to lookup(). If that
        raises an error, prints it and sets the exit code to 1, then moves on."""

        fmt = None
        # Separates the arguments into filenames and options
        # The options are returned as a list of pairs with option name first,
        # and value (the argument after the option) last
        try:
            opts, files = getopt.gnu_getopt(self.args, "c:", ["format="])
        except getopt.GetoptError as err:
            if "requires argument" in err.msg:
                message = f"option requires an argument -- '{err.opt}'"
            else:
                message = f"invalid option -- '{err.opt}'"
            self.errorWrite(f"stat: {message}\n{TRY_HELP}")
            self.exit_code = 1
            return

        if not files:
            self.errorWrite(f"stat: missing operand\n{TRY_HELP}")
            self.exit_code = 1
            return

        for name, value in opts:
            if name == "-c" or name == "--format":
                # Format that will be used
                fmt = value

        for path in files:
            try:
                node = self.lookup(path)
            except OSError as err:
                name = _quoted(path)
                if name == path:
                    # Messages quote every name, also one a shell would not need to
                    name = f"'{path}'"
                self.errorWrite(f"stat: cannot statx {name}: {err.strerror}\n")
                self.exit_code = 1
            else:
                if fmt is None:
                    self.write(self.describe(path, node))
                else:
                    self.write(self.format_output(fmt, path, node) + "\n")

    def lookup(self, path: str) -> fs.Node:
        """Finds the file in the emulated filesystem and returns its node. If it is
        missing, picks the error for call() to print. A link is not followed,
        unless a slash or a dot comes after it."""
        if not path:
            raise _error(errno.ENOENT)
        follow = posixpath.basename(path) in ("", ".", "..")
        full = self.fs.resolve_path(path, self.cwd)
        node: fs.Node | None = None
        if follow or full == "/":
            node = self.fs.getfile(full)
        else:
            # Only the last component may stay a link, so find its directory first
            directory, name = posixpath.split(full)
            parent = self.fs.getfile(directory)
            if parent is not None and parent[fs.A_TYPE] == fs.T_DIR:
                children = parent[fs.A_CONTENTS]
                node = next((x for x in children if x[fs.A_NAME] == name), None)

        if node is None:
            # The closest entry that does exist tells why
            while node is None:
                full = posixpath.dirname(full)
                node = self.fs.getfile(full)
            isdir = node[fs.A_TYPE] == fs.T_DIR
            raise _error(errno.ENOENT if isdir else errno.ENOTDIR)
        if follow and node[fs.A_TYPE] != fs.T_DIR:
            raise _error(errno.ENOTDIR)
        return node

    def describe(self, path: str, node: fs.Node) -> str:
        """Returns the 8 normal stat lines as one string: name, size, type,
        permissions, owner and times."""
        mode, type_name = _mode_and_type(node)
        size = _size(node)
        name = path
        if node[fs.A_TYPE] == fs.T_LINK:
            name += f" -> {node[fs.A_TARGET] or ''}"
        uid, gid = node[fs.A_UID], node[fs.A_GID]
        # The filesystem keeps one time for each entry
        when = _timestamp(node[fs.A_CTIME])
        inode = self.inode(path)
        major, minor = self.device(path)
        links = _links(node)
        blocks = _blocks(node)
        device_type = ""
        full = self.fs.resolve_path(path, self.cwd)
        if full in SPECIAL_FILES:
            type_major, type_minor = SPECIAL_FILES.get(full, (0, 0))
            device_type = f"     Device type: {type_major},{type_minor}"
        return (
            f"  File: {name}\n"
            f"  Size: {size:<10}\tBlocks: {blocks:<10} IO Block: {4096:<6} {type_name}\n"
            f"Device: {major},{minor}\tInode: {inode:<10}  Links: {links}{device_type}\n"
            f"Access: ({stat.S_IMODE(mode):04o}/{stat.filemode(mode)})"
            f"  Uid: ({uid:>5}/{_user_name(uid):>8})"
            f"   Gid: ({gid:>5}/{_group_name(gid):>8})\n"
            f"Access: {when}\n"
            f"Modify: {when}\n"
            f"Change: {when}\n"
            f" Birth: {when}\n"
        )

    def format_output(self, fmt: str, path: str, node: fs.Node) -> str:
        """Returns what stat -c prints: fmt with its % codes filled in."""
        mode, type_name = _mode_and_type(node)
        # The filesystem keeps one time for each entry
        when = _timestamp(node[fs.A_CTIME])
        seconds = str(math.floor(node[fs.A_CTIME]))
        major, minor = self.device(path)
        full = self.fs.resolve_path(path, self.cwd)
        type_major, type_minor = SPECIAL_FILES.get(full, (0, 0))
        result = ""
        values = {
            "n": path,
            "s": str(_size(node)),
            "%": "%",
            "a": f"{stat.S_IMODE(mode):o}",
            "A": stat.filemode(mode),
            "f": f"{mode:x}",
            "F": type_name,
            "u": str(node[fs.A_UID]),
            "g": str(node[fs.A_GID]),
            "U": _user_name(node[fs.A_UID]),
            "G": _group_name(node[fs.A_GID]),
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
            "i": str(self.inode(path)),
            "h": str(_links(node)),
            "b": str(_blocks(node)),
            "d": str(major * 256 + minor),
            "D": f"{major * 256 + minor:x}",
            "t": f"{type_major:x}",
            "T": f"{type_minor:x}",
        }
        i = 0
        while i < len(fmt):
            if fmt[i] == "%" and i + 1 < len(fmt):
                code = fmt[i + 1]
                result += values.get(code, "?")
                i += 2
            else:
                result += fmt[i]
                i += 1
        return result

    def inode(self, path: str) -> int:
        """Returns a simulated, believable inode number, always the same for the same path."""
        # Resolves the full path
        full = self.fs.resolve_path(path, self.cwd)
        if full == "/":
            return 2
        else:
            return 12 + zlib.crc32(full.encode()) % 2621428

    def device(self, path: str) -> tuple[int, int]:
        """The major and minor number of the disk path is on."""
        full = self.fs.resolve_path(path, self.cwd)
        for mount, numbers in DEVICES.items():
            # If full is mount itself, or is inside it, return numbers
            if full == mount or full.startswith(mount + "/"):
                return numbers

        if procfs.root_device(self.fs) == "/dev/vda1":
            return 254, 1
        return 8, 1


commands["/usr/bin/stat"] = Command_stat
commands["stat"] = Command_stat
