# SPDX-FileCopyrightText: 2009 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2016-2023 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: uptime as procps-ng 4.0.2 (Debian 12) prints it, with its
# ABOUTME: -p/--pretty, -s/--since, -h/--help and -V/--version options.

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any

from cowrie.core import utils
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

USAGE = (
    "\nUsage:\n"
    " uptime [options]\n"
    "\n"
    "Options:\n"
    " -p, --pretty   show uptime in pretty format\n"
    " -h, --help     display this help and exit\n"
    " -s, --since    system up since\n"
    " -V, --version  output version information and exit\n"
    "\n"
    "For more details see uptime(1).\n"
)

LONG_OPTIONS = {
    "pretty": "p",
    "help": "h",
    "since": "s",
    "version": "V",
}


def pretty_uptime(total_seconds: float) -> str:
    """The -p form: "up 2 weeks, 3 days, 4 hours, 5 minutes", with the
    zero units left out and "up 0 minutes" for under a minute."""
    minutes = int(total_seconds) // 60
    hours, minutes = divmod(minutes, 60)
    days, hours = divmod(hours, 24)
    years, days = divmod(days, 365)
    weeks, days = divmod(days, 7)
    parts = [
        f"{value} {unit}" + ("s" if value != 1 else "")
        for value, unit in (
            (years, "year"),
            (weeks, "week"),
            (days, "day"),
            (hours, "hour"),
            (minutes, "minute"),
        )
        if value
    ]
    return "up " + (", ".join(parts) if parts else "0 minutes")


class Command_uptime(HoneyPotCommand):
    def call(self) -> None:
        pretty = False
        operands: list[str] = []
        options_done = False
        for arg in self.args:
            if options_done or not arg.startswith("-") or arg == "-":
                operands.append(arg)
                continue
            if arg == "--":
                options_done = True
                continue
            if arg.startswith("--"):
                name, separator, _value = arg[2:].partition("=")
                matches = [long for long in LONG_OPTIONS if long.startswith(name)]
                if len(matches) != 1 or not name:
                    self.error(f"uptime: unrecognized option '--{name}'\n")
                    return
                if separator:
                    self.error(
                        f"uptime: option '--{matches[0]}' doesn't allow an argument\n"
                    )
                    return
                if self.option(LONG_OPTIONS[matches[0]]):
                    return
                pretty = pretty or matches[0] == "pretty"
                continue
            for letter in arg[1:]:
                if letter not in "phsV":
                    self.error(f"uptime: invalid option -- '{letter}'\n")
                    return
                if self.option(letter):
                    return
                pretty = pretty or letter == "p"

        if operands:
            self.error("")
            return
        if pretty:
            self.write(pretty_uptime(self.protocol.uptime()) + "\n")
            return
        self.write(
            "{}  up {},  1 user,  load average: 0.00, 0.00, 0.00\n".format(
                time.strftime("%H:%M:%S"), utils.uptime(self.protocol.uptime())
            )
        )

    def option(self, letter: str) -> bool:
        """Act on one option. procps prints and exits for -s, -h and -V as
        soon as it reads them, so they win over anything after them; -p
        only sets a flag. Returns True when the command is done."""
        if letter == "s":
            self.write(
                time.strftime(
                    "%Y-%m-%d %H:%M:%S",
                    time.localtime(self.protocol.boot_time()),
                )
                + "\n"
            )
        elif letter == "h":
            self.write(USAGE)
        elif letter == "V":
            self.write("uptime from procps-ng 4.0.2\n")
        else:
            return False
        return True

    def error(self, message: str) -> None:
        self.errorWrite(message + USAGE)
        self.exit_code = 1


commands["/usr/bin/uptime"] = Command_uptime
commands["uptime"] = Command_uptime
