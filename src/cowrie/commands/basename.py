# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

"""
basename and dirname, as GNU coreutils 9.1 (Debian 12) prints them
"""

from __future__ import annotations

import getopt
from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

BASENAME_HELP = """Usage: basename NAME [SUFFIX]
  or:  basename OPTION... NAME...
Print NAME with any leading directory components removed.
If specified, also remove a trailing SUFFIX.

Mandatory arguments to long options are mandatory for short options too.
  -a, --multiple       support multiple arguments and treat each as a NAME
  -s, --suffix=SUFFIX  remove a trailing SUFFIX; implies -a
  -z, --zero           end each output line with NUL, not newline
      --help        display this help and exit
      --version     output version information and exit

Examples:
  basename /usr/bin/sort          -> "sort"
  basename include/stdio.h .h     -> "stdio"
  basename -s .h include/stdio.h  -> "stdio"
  basename -a any/str1 any/str2   -> "str1" followed by "str2"

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/basename>
or available locally via: info '(coreutils) basename invocation'
"""

DIRNAME_HELP = """Usage: dirname [OPTION] NAME...
Output each NAME with its last non-slash component and trailing slashes
removed; if NAME contains no /'s, output '.' (meaning the current directory).

  -z, --zero     end each output line with NUL, not newline
      --help        display this help and exit
      --version     output version information and exit

Examples:
  dirname /usr/bin/          -> "/usr"
  dirname dir1/str dir2/str  -> "dir1" followed by "dir2"
  dirname stdio.h            -> "."

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/dirname>
or available locally via: info '(coreutils) dirname invocation'
"""

VERSION = """{name} (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by {authors}.
"""


def base_name(name: str, suffix: str = "") -> str:
    """The last component of name; a name of only slashes gives "/"."""
    stripped = name.rstrip("/")
    if not stripped:
        return "/" if name else ""
    base = stripped.rsplit("/", 1)[-1]
    if suffix and base != suffix and base.endswith(suffix):
        base = base[: -len(suffix)]
    return base


def dir_name(name: str) -> str:
    """name without its last component; "." when it has no slash."""
    stripped = name.rstrip("/")
    if not stripped:
        return "/" if name else "."
    if "/" not in stripped:
        return "."
    return stripped.rsplit("/", 1)[0].rstrip("/") or "/"


class _PathCommand(HoneyPotCommand):
    name = ""

    def usage_error(self, message: str) -> None:
        self.errorWrite(
            f"{self.name}: {message}\nTry '{self.name} --help' for more information.\n"
        )
        self.exit_code = 1

    def option_error(self, err: getopt.GetoptError) -> None:
        if "requires argument" in err.msg and len(err.opt) > 1:
            self.usage_error(f"option '--{err.opt}' requires an argument")
        elif "requires argument" in err.msg:
            self.usage_error(f"option requires an argument -- '{err.opt}'")
        elif len(err.opt) > 1:
            self.usage_error(f"unrecognized option '--{err.opt}'")
        else:
            self.usage_error(f"invalid option -- '{err.opt}'")


class Command_basename(_PathCommand):
    name = "basename"

    def call(self) -> None:
        try:
            # GNU basename stops at the first operand: `basename x -a`
            # takes -a as the suffix
            optlist, args = getopt.getopt(
                self.args, "as:z", ["multiple", "suffix=", "zero", "help", "version"]
            )
        except getopt.GetoptError as err:
            self.option_error(err)
            return

        multiple = False
        suffix = ""
        end = "\n"
        for o, a in optlist:
            if o in ("-a", "--multiple"):
                multiple = True
            elif o in ("-s", "--suffix"):
                multiple = True
                suffix = a
            elif o in ("-z", "--zero"):
                end = "\0"
            elif o == "--help":
                self.write(BASENAME_HELP)
                return
            elif o == "--version":
                self.write(VERSION.format(name=self.name, authors="David MacKenzie"))
                return

        if not args:
            self.usage_error("missing operand")
            return
        if not multiple:
            if len(args) > 2:
                self.usage_error(f"extra operand '{args[2]}'")
                return
            if len(args) == 2:
                suffix = args[1]
            args = args[:1]
        for name in args:
            self.write(base_name(name, suffix) + end)


class Command_dirname(_PathCommand):
    name = "dirname"

    def call(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args, "z", ["zero", "help", "version"]
            )
        except getopt.GetoptError as err:
            self.option_error(err)
            return

        end = "\n"
        for o, _a in optlist:
            if o in ("-z", "--zero"):
                end = "\0"
            elif o == "--help":
                self.write(DIRNAME_HELP)
                return
            elif o == "--version":
                self.write(
                    VERSION.format(
                        name=self.name, authors="David MacKenzie and Jim Meyering"
                    )
                )
                return

        if not args:
            self.usage_error("missing operand")
            return
        for name in args:
            self.write(dir_name(name) + end)


commands["/usr/bin/basename"] = Command_basename
commands["basename"] = Command_basename
commands["/usr/bin/dirname"] = Command_dirname
commands["dirname"] = Command_dirname
