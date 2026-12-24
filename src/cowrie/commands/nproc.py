# SPDX-FileCopyrightText: 2026 Jose Alberto Delgado Cruz
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The nproc command: prints the number of processors listed in the
# ABOUTME: emulated /proc/cpuinfo, as nproc of GNU coreutils 9.1 does.

"""
nproc, as GNU coreutils 9.1 (Debian 12) has it. The count is the number of
"processor" entries in the emulated /proc/cpuinfo, so it agrees with what
``lscpu`` style tools and ``cat /proc/cpuinfo`` show on the same session.
"""

from __future__ import annotations

import getopt

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands: dict[str, type[HoneyPotCommand]] = {}

TRY_HELP = "Try 'nproc --help' for more information.\n"

HELP = """Usage: nproc [OPTION]...
Print the number of processing units available to the current process,
which may be less than the number of online processors

      --all      print the number of installed processors
      --ignore=N  if possible, exclude N processing units
      --help     display this help and exit
      --version  output version information and exit

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/nproc>
or available locally via: info '(coreutils) nproc invocation'
"""

VERSION = """nproc (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Giuseppe Scrivano and Assaf Gordon.
"""


class Command_nproc(HoneyPotCommand):
    """
    nproc [--all] [--ignore=N]
    """

    def call(self) -> None:
        try:
            opts, operands = getopt.gnu_getopt(
                self.args, "", ["all", "ignore=", "help", "version"]
            )
        except getopt.GetoptError as err:
            self.usage_error(self.describe(err))
            return

        ignore = 0
        for name, value in opts:
            if name == "--help":
                self.write(HELP)
                return
            if name == "--version":
                self.write(VERSION)
                return
            if name == "--ignore":
                if not value.isascii() or not value.isdigit():
                    self.errorWrite(f"nproc: invalid number: '{value}'\n")
                    self.exit_code = 1
                    return
                ignore = int(value)

        if operands:
            self.usage_error(f"extra operand '{operands[0]}'")
            return

        try:
            cpuinfo = self.fs.file_contents("/proc/cpuinfo").decode(errors="replace")
        except FileNotFound:
            cpuinfo = ""
        count = sum(
            1
            for line in cpuinfo.splitlines()
            if line.partition(":")[0].strip() == "processor"
        )
        # A kernel always runs on at least one processor; nproc never prints less
        count = max(count, 1)
        self.write(f"{max(count - ignore, 1)}\n")

    def describe(self, err: getopt.GetoptError) -> str:
        """The wording of GNU getopt_long for an option it rejects."""
        if err.msg.endswith("requires argument"):
            return f"option '--{err.opt}' requires an argument"
        if err.msg.endswith("must not have an argument"):
            return f"option '--{err.opt}' doesn't allow an argument"
        if "not a unique prefix" in err.msg:
            return f"option '--{err.opt}' is ambiguous"
        if err.msg.startswith("option --"):
            return f"unrecognized option '--{err.opt}'"
        return f"invalid option -- '{err.opt}'"

    def usage_error(self, message: str) -> None:
        self.errorWrite(f"nproc: {message}\n{TRY_HELP}")
        self.exit_code = 1


commands["/usr/bin/nproc"] = Command_nproc
commands["nproc"] = Command_nproc
