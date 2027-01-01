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


MAX_LIMIT = (1 << 63) - 1


def shown(value: int | None) -> str:
    return "unlimited" if value is None else str(value)


def _exceeds(value: int | None, ceiling: int | None) -> bool:
    if ceiling is None:
        return False
    return value is None or value > ceiling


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
            bad_opt = "--" if err.msg.startswith("option --") else f"-{err.opt}"
            self.errorWrite(
                f"{self.shell.error_prefix()}ulimit: {bad_opt}: invalid option\n"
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
        index = 1 if (hard and not soft) else 0
        if show_all:
            for one, line, _soft, _hard in RESOURCES:
                self.write(f"{line} {shown(limits[one][index])}\n")
            return
        if not args:
            self.write(f"{shown(limits[letter][index])}\n")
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
        elif text.isascii() and text.isdigit():
            if len(text) > 19 or int(text) > MAX_LIMIT:
                self.errorWrite(
                    f"{self.shell.error_prefix()}ulimit: {text}: limit out of range\n"
                )
                self.exit_code = 1
                return
            value = int(text)
        else:
            self.errorWrite(
                f"{self.shell.error_prefix()}ulimit: {text}: invalid number\n"
            )
            self.exit_code = 1
            return

        if letter == "p":
            self.cannot_modify(letter, "Invalid argument")
            return

        current = limits[letter]
        set_soft = soft or not hard
        set_hard = hard or not soft
        new_soft = value if set_soft else current[0]
        new_hard = value if set_hard else current[1]

        # Non-root cannot raise a hard limit; no process can set soft > hard.
        if self.user.get("uid") != 0 and set_hard and _exceeds(new_hard, current[1]):
            self.cannot_modify(letter, "Operation not permitted")
            return
        if _exceeds(new_soft, new_hard):
            self.cannot_modify(letter, "Invalid argument")
            return
        current[0] = new_soft
        current[1] = new_hard

    def cannot_modify(self, letter: str, reason: str) -> None:
        self.errorWrite(
            f"{self.shell.error_prefix()}ulimit: {NAMES[letter]}: "
            f"cannot modify limit: {reason}\n"
        )
        self.exit_code = 1


commands["ulimit"] = Command_ulimit
