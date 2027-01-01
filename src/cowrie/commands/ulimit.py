# SPDX-FileCopyrightText: 2017-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The ulimit builtin: the resource limits of the session, as
# ABOUTME: bash 5.2 prints them, kept for the rest of the session.

"""
ulimit, as the bash 5.2 builtin on Debian 12 has it. Bots probe
``ulimit -n`` after login, so the open files limit has to answer.
"""

from __future__ import annotations

import getopt

from cowrie.shell.command import HoneyPotCommand

commands = {}

USAGE = "ulimit: usage: ulimit [-SHabcdefiklmnpqrstuvxPRT] [limit]\n"

# The resources in the order ulimit -a lists them: the letter, the line
# bash prints for it, and the soft and hard limits of the emulated
# machine. None is unlimited.
RESOURCES = (
    ("R", "real-time non-blocking time  (microseconds, -R)", None, None),
    ("c", "core file size              (blocks, -c)", 0, None),
    ("d", "data seg size               (kbytes, -d)", None, None),
    ("e", "scheduling priority                 (-e)", 0, 0),
    ("f", "file size                   (blocks, -f)", None, None),
    ("i", "pending signals                     (-i)", 14965, 14965),
    ("l", "max locked memory           (kbytes, -l)", 8192, 8192),
    ("m", "max memory size             (kbytes, -m)", None, None),
    ("n", "open files                          (-n)", 1024, 524288),
    ("p", "pipe size                (512 bytes, -p)", 8, 8),
    ("q", "POSIX message queues         (bytes, -q)", 819200, 819200),
    ("r", "real-time priority                  (-r)", 0, 0),
    ("s", "stack size                  (kbytes, -s)", 8192, None),
    ("t", "cpu time                   (seconds, -t)", None, None),
    ("u", "max user processes                  (-u)", 14965, 14965),
    ("v", "virtual memory              (kbytes, -v)", None, None),
    ("x", "file locks                          (-x)", None, None),
)

NAMES = {
    "R": "real-time non-blocking time",
    "c": "core file size",
    "d": "data seg size",
    "e": "scheduling priority",
    "f": "file size",
    "i": "pending signals",
    "l": "max locked memory",
    "m": "max memory size",
    "n": "open files",
    "p": "pipe size",
    "q": "POSIX message queues",
    "r": "real-time priority",
    "s": "stack size",
    "t": "cpu time",
    "u": "max user processes",
    "v": "virtual memory",
    "x": "file locks",
}


def shown(value: int | None) -> str:
    return "unlimited" if value is None else str(value)


class Command_ulimit(HoneyPotCommand):
    """
    ulimit [-SHa] [-cdefilmnpqrstuvxR] [limit]
    """

    def limits(self) -> dict[str, list[int | None]]:
        """The soft and hard limit of each resource, kept on the shell so
        a limit set now is the one reported for the rest of the session."""
        stored = getattr(self.shell, "ulimit_values", None)
        if stored is None:
            stored = {letter: [soft, hard] for letter, _line, soft, hard in RESOURCES}
            self.shell.ulimit_values = stored
        return stored

    def call(self) -> None:
        try:
            opts, args = getopt.getopt(self.args, "SHacdefilmnpqrstuvxR")
        except getopt.GetoptError as err:
            self.errorWrite(
                f"{self.shell.error_prefix()}ulimit: -{err.opt}: invalid option\n"
            )
            self.errorWrite(USAGE)
            self.exit_code = 2
            return

        hard = False
        soft = False
        show_all = False
        letter = "f"
        for name, _value in opts:
            if name == "-H":
                hard = True
            elif name == "-S":
                soft = True
            elif name == "-a":
                show_all = True
            else:
                letter = name[1]

        limits = self.limits()
        if show_all and not args:
            for one, line, _soft, _hard in RESOURCES:
                value = limits[one][1 if hard else 0]
                self.write(f"{line} {shown(value)}\n")
            return
        if not args:
            self.write(f"{shown(limits[letter][1 if hard else 0])}\n")
            return
        self.set_limit(letter, args[0], hard=hard, soft=soft)

    def set_limit(self, letter: str, text: str, *, hard: bool, soft: bool) -> None:
        limits = self.limits()
        if text == "unlimited":
            value = None
        elif text == "hard":
            value = limits[letter][1]
        elif text == "soft":
            value = limits[letter][0]
        elif text.isdigit():
            value = int(text)
        else:
            self.errorWrite(
                f"{self.shell.error_prefix()}ulimit: {text}: invalid number\n"
            )
            self.exit_code = 1
            return

        # Raising a hard limit, or a soft limit past the hard one, is
        # refused for a process without privilege. Root may raise both.
        current = limits[letter]
        if self.user.get("uid") != 0:
            ceiling = current[1]
            if hard and ceiling is not None and (value is None or value > ceiling):
                self.refuse(letter)
                return
            if not hard and ceiling is not None and (value is None or value > ceiling):
                self.refuse(letter)
                return
        if hard or not soft:
            current[1] = value
        if soft or not hard:
            current[0] = value

    def refuse(self, letter: str) -> None:
        self.errorWrite(
            f"{self.shell.error_prefix()}ulimit: {NAMES[letter]}: "
            "cannot modify limit: Operation not permitted\n"
        )
        self.exit_code = 1


commands["ulimit"] = Command_ulimit
