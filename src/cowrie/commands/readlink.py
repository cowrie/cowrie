# SPDX-FileCopyrightText: 2026 Ilie Nicu-Fabian
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The readlink command: prints the target of a symbolic link, or with
# ABOUTME: -f, -e or -m the canonical path, as GNU coreutils 9.1 does.

from __future__ import annotations

import errno
import getopt
import os
import posixpath
import re

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import (
    A_CONTENTS,
    A_NAME,
    A_TARGET,
    A_TYPE,
    T_DIR,
    T_LINK,
    Node,
)

commands: dict[str, type[HoneyPotCommand]] = {}

# Links followed for one path before it is taken for a loop, as in Linux.
MAX_LINKS = 40

LONG_OPTIONS = [
    "canonicalize",
    "canonicalize-existing",
    "canonicalize-missing",
    "no-newline",
    "quiet",
    "silent",
    "verbose",
    "zero",
    "help",
    "version",
]

TRY_HELP = "Try 'readlink --help' for more information.\n"

HELP = """Usage: readlink [OPTION]... FILE...
Print value of a symbolic link or canonical file name

  -f, --canonicalize            canonicalize by following every symlink in
                                every component of the given name recursively;
                                all but the last component must exist
  -e, --canonicalize-existing   canonicalize by following every symlink in
                                every component of the given name recursively,
                                all components must exist
  -m, --canonicalize-missing    canonicalize by following every symlink in
                                every component of the given name recursively,
                                without requirements on components existence
  -n, --no-newline              do not output the trailing delimiter
  -q, --quiet
  -s, --silent                  suppress most error messages (on by default)
  -v, --verbose                 report error messages
  -z, --zero                    end each output line with NUL, not newline
      --help        display this help and exit
      --version     output version information and exit

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/readlink>
or available locally via: info '(coreutils) readlink invocation'
"""

VERSION = """readlink (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Dmitry V. Levin.
"""


def _error(code: int) -> OSError:
    return OSError(code, os.strerror(code))


def _quoted(name: str) -> str:
    """name as GNU coreutils shows it in a message: quoted if a shell needs it."""
    if re.fullmatch(r"[\w%+,./@{}\]-][\w%+,./@{}\]#~-]*", name):
        return name
    if "'" in name and re.fullmatch(r"[\w%+,./@\]' :-]+", name):
        return f'"{name}"'
    return "'" + name.replace("'", r"'\''") + "'"


def _child(directory: Node | None, name: str) -> Node | None:
    """The entry name in directory; None if there is none, or no directory."""
    if directory is None or directory[A_TYPE] != T_DIR:
        return None
    return next((x for x in directory[A_CONTENTS] if x[A_NAME] == name), None)


class Command_readlink(HoneyPotCommand):
    """
    readlink [-f | -e | -m] [-n] [-q | -s | -v] [-z] FILE...
    """

    def call(self) -> None:
        try:
            opts, operands = getopt.gnu_getopt(self.args, "femnqsvz", LONG_OPTIONS)
        except getopt.GetoptError as err:
            self.usage_error(self.describe(err))
            return

        mode = ""
        newline = True
        verbose = False
        delimiter = "\n"
        for name, _ in opts:
            if name == "--help":
                self.write(HELP)
                return
            if name == "--version":
                self.write(VERSION)
                return
            if name in ("-f", "--canonicalize"):
                mode = "f"
            elif name in ("-e", "--canonicalize-existing"):
                mode = "e"
            elif name in ("-m", "--canonicalize-missing"):
                mode = "m"
            elif name in ("-n", "--no-newline"):
                newline = False
            elif name in ("-v", "--verbose"):
                verbose = True
            elif name in ("-z", "--zero"):
                delimiter = "\0"
            else:
                verbose = False

        if not operands:
            self.usage_error("missing operand")
            return
        if len(operands) > 1 and not newline:
            self.errorWrite("readlink: ignoring --no-newline with multiple arguments\n")
            newline = True

        for operand in operands:
            try:
                if mode:
                    result = self.canonicalize(operand, mode)
                else:
                    result = self.link_target(operand)
            except OSError as err:
                self.exit_code = 1
                if verbose:
                    self.errorWrite(f"readlink: {_quoted(operand)}: {err.strerror}\n")
                continue
            self.write(result + (delimiter if newline else ""))

    def link_target(self, path: str) -> str:
        """The target stored in the link at path, as readlink(2) returns it."""
        directory, name = posixpath.split(path)
        if name in ("", ".", ".."):
            # Not a link: a slash or a dot follows the link before it
            self.canonicalize(path, "e")
            raise _error(errno.EINVAL)
        # The slash makes anything but a directory an error
        parent = self.canonicalize(f"{directory or '.'}/", "e")
        node = self.fs.getfile(posixpath.join(parent, name), follow_symlinks=False)
        if node is None or (node[A_TYPE] == T_LINK and not node[A_TARGET]):
            raise _error(errno.ENOENT)
        if node[A_TYPE] != T_LINK:
            raise _error(errno.EINVAL)
        return str(node[A_TARGET])

    def canonicalize(self, path: str, mode: str) -> str:
        """The absolute path of path without links, "." or "..". Mode "e" needs
        every component to exist, "f" all but the last, and "m" none.

        This walks the entries itself and counts the links it follows.
        getfile() follows them by recursion, without end in a loop."""
        if not path:
            raise _error(errno.ENOENT)
        # Components still to walk, the next one last. A trailing slash leaves
        # an empty one, which only a directory may have after it.
        pending = posixpath.join(self.cwd, path).split("/")[::-1]
        # The components walked, and their entries after that of the root
        names: list[str] = []
        nodes = [self.fs.getfile("/")]
        links = 0
        while pending:
            name = pending.pop()
            if name in ("", "."):
                continue
            if name == "..":
                if names:
                    names.pop()
                    nodes.pop()
                continue
            node = _child(nodes[-1], name)
            if node is not None and node[A_TYPE] == T_LINK:
                target = node[A_TARGET]
                if target and links < MAX_LINKS:
                    links += 1
                    # The filesystem resolves every target from the root
                    names.clear()
                    del nodes[1:]
                    pending.extend(target.split("/")[::-1])
                    continue
                if mode != "m":
                    raise _error(errno.ELOOP if target else errno.ENOENT)
            elif mode != "m":
                if node is None:
                    if mode == "e" or any(pending):
                        raise _error(errno.ENOENT)
                elif node[A_TYPE] != T_DIR and pending:
                    raise _error(errno.ENOTDIR)
            names.append(name)
            nodes.append(node)
        return "/" + "/".join(names)

    def describe(self, err: getopt.GetoptError) -> str:
        """The wording of GNU getopt_long for an option it rejects."""
        if err.msg.endswith("must not have an argument"):
            return f"option '--{err.opt}' doesn't allow an argument"
        if "not a unique prefix" in err.msg:
            matches = [f"'--{x}'" for x in LONG_OPTIONS if x.startswith(err.opt)]
            return (
                f"option '--{err.opt}' is ambiguous; possibilities: {' '.join(matches)}"
            )
        if err.msg.startswith("option --"):
            return f"unrecognized option '--{err.opt}'"
        return f"invalid option -- '{err.opt}'"

    def usage_error(self, message: str) -> None:
        self.errorWrite(f"readlink: {message}\n{TRY_HELP}")
        self.exit_code = 1


commands["/usr/bin/readlink"] = Command_readlink
commands["readlink"] = Command_readlink
