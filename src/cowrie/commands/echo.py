# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt
from typing import TYPE_CHECKING, Any

from cowrie.commands.printf import expand_escapes
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_echo(HoneyPotCommand):
    def call(self) -> None:
        newline = True
        escape_decode = False

        try:
            optlist, args = getopt.getopt(self.args, "eEn")
            for opt in optlist:
                if opt[0] == "-e":
                    escape_decode = True
                elif opt[0] == "-E":
                    escape_decode = False
                elif opt[0] == "-n":
                    newline = False
        except Exception:
            args = self.args

        string = " ".join(args)
        if escape_decode:
            data, stopped = expand_escapes(string, in_echo=True)
            # \c ends the output there, the newline included.
            if newline and not stopped:
                data += b"\n"
            self.writeBytes(data)
        else:
            self.write(string + "\n" if newline else string)


commands["/bin/echo"] = Command_echo
commands["echo"] = Command_echo
