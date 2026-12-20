# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

"""
atq and atrm of the package "at": the queue of jobs waiting to run. The
queue is always empty.
"""

from __future__ import annotations

from cowrie.shell.command import HoneyPotCommand

commands: dict[str, type[HoneyPotCommand]] = {}

# at 3.2.5 of Debian 12
USAGE = (
    "Usage: at [-V] [-q x] [-f file] [-u username] [-mMlbv] timespec ...\n"
    "       at [-V] [-q x] [-f file] [-u username] [-mMlbv] -t time\n"
    "       at -c job ...\n"
    "       at [-V] -l [-o timeformat] [job ...]\n"
    "       atq [-V] [-q x] [-o timeformat] [job ...]\n"
    "       at [ -rd ] job ...\n"
    "       atrm [-V] job ...\n"
    "       batch\n"
)


class Command_atq(HoneyPotCommand):
    """``atq [-q x] [job ...]``: lists the waiting jobs. There are none, so
    it prints nothing."""

    def call(self) -> None:
        skip = False
        for arg in self.args:
            if skip:
                skip = False
            elif arg in ("-q", "-o"):
                skip = True
            elif arg.startswith("-") and arg[1:2] not in ("", *"Vqo"):
                self.errorWrite(f"atq: invalid option -- '{arg[1]}'\n{USAGE}")
                self.exit_code = 1
                return
            elif not arg.startswith("-") and not arg.isdigit():
                self.errorWrite("atq: invalid job number\n")
                self.exit_code = 1
                return


class Command_atrm(HoneyPotCommand):
    """``atrm job ...``: removes a waiting job. No job is waiting, so every
    number is one it cannot find."""

    def call(self) -> None:
        if not self.args:
            self.errorWrite(USAGE)
            self.exit_code = 1
            return
        self.exit_code = 1
        for arg in self.args:
            if arg.startswith("-") and len(arg) > 1:
                self.errorWrite(f"atrm: invalid option -- '{arg[1]}'\n{USAGE}")
                return
            if not arg.isdigit():
                self.errorWrite(f"at: unknown jobid: {arg}\n")
                return
            self.errorWrite(f"Cannot find jobid {arg}\n")


commands["/usr/bin/atq"] = Command_atq
commands["atq"] = Command_atq
commands["/usr/bin/atrm"] = Command_atrm
commands["atrm"] = Command_atrm
