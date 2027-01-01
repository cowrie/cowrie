# SPDX-FileCopyrightText: 2018 Danilo Vargas <danilo.vargas@csiete.org>
# SPDX-FileCopyrightText: 2018-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The du command: disk usage of files and directories, counted
# ABOUTME: from the emulated filesystem the way GNU du counts blocks.

from __future__ import annotations

import getopt
import math
import posixpath

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import A_CONTENTS, A_NAME, A_SIZE, A_TYPE, T_DIR, T_LINK, Node

commands = {}

HELP = """Usage: du [OPTION]... [FILE]...
  or:  du [OPTION]... --files0-from=F
Summarize disk usage of the set of FILEs, recursively for directories.

Mandatory arguments to long options are mandatory for short options too.
  -0, --null            end each output line with NUL, not newline
  -a, --all             write counts for all files, not just directories
      --apparent-size   print apparent sizes, rather than disk usage; although
                          the apparent size is usually smaller, it may be
                          larger due to holes in ('sparse') files, internal
                          fragmentation, indirect blocks, and the like
  -B, --block-size=SIZE  scale sizes by SIZE before printing them; e.g.,
                           '-BM' prints sizes in units of 1,048,576 bytes;
                           see SIZE format below
  -b, --bytes           equivalent to '--apparent-size --block-size=1'
  -c, --total           produce a grand total
  -D, --dereference-args  dereference only symlinks that are listed on the
                          command line
  -d, --max-depth=N     print the total for a directory (or file, with --all)
                          only if it is N or fewer levels below the command
                          line argument;  --max-depth=0 is the same as
                          --summarize
      --files0-from=F   summarize disk usage of the
                          NUL-terminated file names specified in file F;
                          if F is -, then read names from standard input
  -H                    equivalent to --dereference-args (-D)
  -h, --human-readable  print sizes in human readable format (e.g., 1K 234M 2G)
      --inodes          list inode usage information instead of block usage
  -k                    like --block-size=1K
  -L, --dereference     dereference all symbolic links
  -l, --count-links     count sizes many times if hard linked
  -m                    like --block-size=1M
  -P, --no-dereference  don't follow any symbolic links (this is the default)
  -S, --separate-dirs   for directories do not include size of subdirectories
      --si              like -h, but use powers of 1000 not 1024
  -s, --summarize       display only a total for each argument
  -t, --threshold=SIZE  exclude entries smaller than SIZE if positive,
                          or entries greater than SIZE if negative
      --time            show time of the last modification of any file in the
                          directory, or any of its subdirectories
      --time=WORD       show time as WORD instead of modification time:
                          atime, access, use, ctime or status
      --time-style=STYLE  show times using STYLE, which can be:
                            full-iso, long-iso, iso, or +FORMAT;
                            FORMAT is interpreted like in 'date'
  -X, --exclude-from=FILE  exclude files that match any pattern in FILE
      --exclude=PATTERN    exclude files that match PATTERN
  -x, --one-file-system    skip directories on different file systems
      --help     display this help and exit
      --version  output version information and exit

Display values are in units of the first available SIZE from --block-size,
and the DU_BLOCK_SIZE, BLOCK_SIZE and BLOCKSIZE environment variables.
Otherwise, units default to 1024 bytes (or 512 if POSIXLY_CORRECT is set).

The SIZE argument is an integer and optional unit (example: 10K is 10*1024).
Units are K,M,G,T,P,E,Z,Y (powers of 1024) or KB,MB,... (powers of 1000).

GNU coreutils online help: <http://www.gnu.org/software/coreutils/>
Report du translation bugs to <http://translationproject.org/team/>
Full documentation at: <http://www.gnu.org/software/coreutils/du>
or available locally via: info '(coreutils) du invocation'\n"""

VERSION = """du (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Torbjorn Granlund, David MacKenzie, Paul Eggert,
and Jim Meyering.
"""

# One block of the emulated disk, in bytes. A file or directory takes
# whole blocks, so even a small file counts as one block.
BLOCK = 4096


def human_size(size: int) -> str:
    """A byte count as du -h prints it: 4.0K, 12K, 1.5M. Sizes round up,
    so a file never looks smaller than it is."""
    if size < 1024:
        return str(size)
    value = float(size)
    for unit in "KMGTPEZY":
        value /= 1024
        if value < 10:
            return f"{math.ceil(value * 10) / 10:.1f}{unit}"
        if value < 1024:
            return f"{math.ceil(value):.0f}{unit}"
    return f"{math.ceil(value):.0f}Y"


class Command_du(HoneyPotCommand):
    """
    du [OPTION]... [FILE]...
    """

    def call(self) -> None:
        try:
            opts, operands = getopt.gnu_getopt(
                self.args,
                "0abchkmsd:",
                [
                    "null",
                    "all",
                    "bytes",
                    "total",
                    "human-readable",
                    "summarize",
                    "apparent-size",
                    "max-depth=",
                    "help",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            self.usage_error(self.describe(err))
            return

        self.show_all = False
        self.summarize = False
        self.human = False
        self.apparent = False
        self.grand_total = False
        self.max_depth: int | None = None
        self.end = "\n"
        # Sizes are printed in units of this many bytes.
        self.unit = 1024
        for name, value in opts:
            if name == "--help":
                self.write(HELP)
                return
            if name == "--version":
                self.write(VERSION)
                return
            if name in ("-a", "--all"):
                self.show_all = True
            elif name in ("-s", "--summarize"):
                self.summarize = True
            elif name in ("-h", "--human-readable"):
                self.human = True
            elif name in ("-c", "--total"):
                self.grand_total = True
            elif name in ("-0", "--null"):
                self.end = "\0"
            elif name == "-k":
                self.unit = 1024
            elif name == "-m":
                self.unit = 1024 * 1024
            elif name in ("-b", "--bytes"):
                self.apparent = True
                self.unit = 1
            elif name == "--apparent-size":
                self.apparent = True
            elif name in ("-d", "--max-depth"):
                if not value.lstrip("-").isdigit():
                    self.usage_error(f"invalid maximum depth '{value}'")
                    return
                depth = int(value)
                self.max_depth = depth if depth >= 0 else None
        if self.summarize and self.show_all:
            self.usage_error("cannot both summarize and show all entries")
            return
        if self.summarize:
            self.max_depth = 0

        total = 0
        for operand in operands or ["."]:
            total += self.report(operand)
        if self.grand_total:
            self.write(f"{self.format(total)}\ttotal{self.end}")

    def describe(self, err: getopt.GetoptError) -> str:
        if err.msg.endswith("requires argument"):
            if len(err.opt) > 1:
                return f"option '--{err.opt}' requires an argument"
            return f"option requires an argument -- '{err.opt}'"
        if len(err.opt) > 1:
            return f"unrecognized option '--{err.opt}'"
        return f"invalid option -- '{err.opt}'"

    def usage_error(self, message: str) -> None:
        self.errorWrite(f"du: {message}\nTry 'du --help' for more information.\n")
        self.exit_code = 1

    def format(self, size: int) -> str:
        if self.human:
            return human_size(size)
        return str(-(-size // self.unit))

    def entry_size(self, node: Node) -> int:
        """The bytes one entry itself takes, without what is below it."""
        if node[A_TYPE] == T_LINK:
            return node[A_SIZE] if self.apparent else 0
        if self.apparent:
            return int(node[A_SIZE])
        return max(BLOCK, -(-int(node[A_SIZE]) // BLOCK) * BLOCK)

    def report(self, operand: str) -> int:
        """Print the usage of one operand and return its size in bytes."""
        path = self.fs.resolve_path(operand, self.cwd)
        node = self.fs.getfile(path, follow_symlinks=False)
        if node is None:
            self.errorWrite(
                f"du: cannot access '{operand}': No such file or directory\n"
            )
            self.exit_code = 1
            return 0
        if node[A_TYPE] != T_DIR:
            size = self.entry_size(node)
            self.write(f"{self.format(size)}\t{operand}{self.end}")
            return size
        return self.report_dir(node, operand, 0)

    def report_dir(self, node: Node, name: str, depth: int) -> int:
        """Print a directory after its subdirectories, as du does, and
        return the size of everything below it plus its own block."""
        size = self.entry_size(node)
        for child in sorted(node[A_CONTENTS], key=lambda entry: entry[A_NAME]):
            child_name = posixpath.join(name.rstrip("/") or "/", child[A_NAME])
            if child[A_TYPE] == T_DIR:
                size += self.report_dir(child, child_name, depth + 1)
            else:
                child_size = self.entry_size(child)
                size += child_size
                if self.show_all and self.within_depth(depth + 1):
                    self.write(f"{self.format(child_size)}\t{child_name}{self.end}")
        if self.within_depth(depth):
            self.write(f"{self.format(size)}\t{name}{self.end}")
        return size

    def within_depth(self, depth: int) -> bool:
        return self.max_depth is None or depth <= self.max_depth


commands["/usr/bin/du"] = Command_du
commands["du"] = Command_du
