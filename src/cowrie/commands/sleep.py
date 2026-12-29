# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The sleep command: waits the given number of seconds, then exits;
# ABOUTME: Ctrl-C stops it early.

"""
This module contains the sleep command
"""

from __future__ import annotations

import getopt
import re

from cowrie.shell.command import HoneyPotCommand

commands = {}


class Command_sleep(HoneyPotCommand):
    """
    Sleep
    """

    # A decimal number or "inf" as GNU sleep reads it. float() alone would also
    # take "nan" and "1_0", which GNU sleep refuses.
    pattern = re.compile(
        r"(\+?(?:(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
        r"|(?i:inf|infinity)))[smhd]?"
    )

    def print_usage_error(self, error_msg: str = "") -> None:
        """Print usage error message"""
        if error_msg:
            self.errorWrite(f"sleep: {error_msg}\n")
        self.errorWrite("Try 'sleep --help' for more information.\n")

    def print_help_message(self) -> None:
        self.write("""
Usage: sleep NUMBER[SUFFIX]...
  or:  sleep OPTION
Pause for NUMBER seconds.  SUFFIX may be 's' for seconds (the default),
'm' for minutes, 'h' for hours or 'd' for days.  NUMBER need not be an
integer.  Given two or more arguments, pause for the amount of time
specified by the sum of their values.

      --help        display this help and exit
      --version     output version information and exit

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/sleep>
""")

    def print_version(self) -> None:
        self.write("""
sleep (GNU coreutils) 8.3
Copyright (C) 2018 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Jim Meyering and Paul Eggert.
""")

    def start(self) -> None:
        try:
            optlist, arglist = getopt.getopt(self.args, "", ["help", "version"])
        except getopt.GetoptError as err:
            # Check if the error was caused by a long option (--option)
            if f"--{err.opt}" in self.args:
                message = "unrecognized option"
            else:
                # Short options (-o) are not supported
                message = "invalid option --"

            self.print_usage_error(f"{message} '{err.opt}'")
            self.exit(1)
            return

        # Handle help option first - print help and exit immediately
        if "--help" in [o[0] for o in optlist]:
            self.print_help_message()
            self.exit()
            return

        # Handle version option then - print version and exit immediately
        if "--version" in [o[0] for o in optlist]:
            self.print_version()
            self.exit()
            return

        # Handle no arguments
        if not arglist:
            self.print_usage_error("missing operand")
            self.exit(1)
            return

        # Handle multiple arguments
        # From help: given two or more arguments,
        # pause for the amount of timespecified by the sum of their values
        _time = 0.0
        for arg in arglist:
            m = self.pattern.fullmatch(arg)
            if not m:
                self.print_usage_error(f"invalid time interval ‘{arg}’")
                self.exit(1)
                return

            # Ignore time suffix (s/m/h/d) and accumulate value as seconds
            _time += float(m.group(1))

        self.callLater(_time, self.exit)


commands["/bin/sleep"] = Command_sleep
commands["sleep"] = Command_sleep
