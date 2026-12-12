# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
ps, as procps-ng 4.0.2 of Debian 12 prints it.

The processes are the operator's process list (``[shell] processes``, or the
bundled one) followed by this session's own: the SSH server process of the
connection, the login shell and this ps. Which of them are listed and in which
columns follows the options, in both notations ps knows: ``ps -ef`` and
``ps aux``.
"""

from __future__ import annotations

import posixpath
import time
from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import FD_TERMINAL

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

VERSION = "ps from procps-ng 4.0.2\n"

USAGE = """
Usage:
 ps [options]

 Try 'ps --help <simple|list|output|threads|misc|all>'
  or 'ps --help <s|l|o|t|m|a>'
 for additional help text.

For more details see ps(1).
"""

# The processes listed when the operator's process list is missing.
FALLBACK_PROCESSES: list[dict[str, Any]] = [
    {"PID": 1, "USER": "root", "STAT": "Ss", "VSZ": 2150400, "RSS": 704512, "MEM": 0.1, "TIME": 0.07, "COMMAND": "init [2]"},
    {"PID": 2, "USER": "root", "STAT": "S<", "COMMAND": "[kthreadd]"},
]  # fmt: skip

# Options in the notation with a dash that take a list, and the ones that
# only change columns this ps does not print: they are accepted and ignored.
DASH_LISTS = "pUuCt"
DASH_IGNORED = "HjlyLTMZcmNnVs"
DASH_IGNORED_LISTS = "gGoOk"
# The same for the notation without a dash.
BSD_LISTS = "pUt"
BSD_IGNORED = "ecfjlsvXLmnSH"
BSD_IGNORED_LISTS = "oOk"

# Long options that switch the header off, set the width, take a list as
# the option letter does, or take a list this ps ignores.
LONG_NO_HEADER = (
    "--no-header",
    "--no-headers",
    "--no-heading",
    "--no-headings",
    "--noheader",
    "--noheaders",
    "--noheading",
    "--noheadings",
)
LONG_COLUMNS = ("--cols", "--columns", "--width")
LONG_LISTS = {"--pid": "p", "--user": "U", "--User": "U"}
LONG_IGNORED_LISTS = (
    "--ppid",
    "--sid",
    "--tty",
    "--group",
    "--Group",
    "--lines",
    "--rows",
    "--sort",
    "--format",
)
LONG_IGNORED = (
    "--forest",
    "--header",
    "--headers",
    "--heading",
    "--headings",
    "--cumulative",
    "--deselect",
    "--context",
)

# What ps says about an option it does not take.
BAD_COLUMNS = "number of columns must be positive integer"
BAD_LONG = "unknown gnu long option"
BAD_LIST = "list of process IDs must follow -p"
BAD_DASH = "unsupported SysV option"
BAD_BSD = "unsupported option (BSD syntax)"
BAD_PIDS = "process ID list syntax error"


class UsageError(Exception):
    """An option ps does not know."""


def comm_of(command: str) -> str:
    """The name of a process as the kernel keeps it: the program without its
    path and arguments, a kernel thread without its brackets."""
    command = command.strip()
    if command.startswith("[") and command.endswith("]"):
        return command[1:-1]
    words = command.split()
    if not words:
        return ""
    return posixpath.basename(words[0]).lstrip("-").rstrip(":")[:15]


def clock(spent: float, *, hours: bool) -> str:
    """CPU time, which the process list keeps as minutes.seconds: 00:00:48
    for the columns of ``ps -ef``, 0:48 for those of ``ps aux``."""
    minutes = int(spent)
    seconds = min(59, round((spent - minutes) * 100))
    if hours:
        return f"{minutes // 60:02d}:{minutes % 60:02d}:{seconds:02d}"
    return f"{minutes}:{seconds:02d}"


def next_word(args: list[str]) -> str:
    """Take the next word off the arguments, "" when there is none."""
    return args.pop(0) if args else ""


def is_number(text: str) -> bool:
    """Whether a word is a number as the tools read one: ASCII digits, few
    enough to fit the C long they keep it in."""
    return text.isascii() and text.isdigit() and len(text) <= 18


def split_list(text: str) -> list[str]:
    return [item for item in text.replace(",", " ").split() if item]


def terminal_of(command: HoneyPotCommand) -> str:
    """The terminal of a command's session, "?" for a command without one."""
    if getattr(command.protocol.terminal, "has_pty", True):
        return "pts/0"
    return "?"


def parent_of(row: dict[str, Any]) -> int:
    """The parent of a listed process. The list does not name it: a kernel
    thread belongs to kthreadd, a service to the first process."""
    name = str(row.get("COMMAND", "")).strip()
    if int(row["PID"]) == 1 or name == "[kthreadd]":
        return 0
    if name.startswith("[") and name.endswith("]"):
        return 2
    return 1


def machine_processes(
    command: HoneyPotCommand, own: str | None = None
) -> list[dict[str, Any]]:
    """Every process of the machine as ``command`` sees it: the operator's
    process list, then the SSH server process of this connection, the login
    shell and the command itself. ``own`` is the command line of the command;
    None for a shell builtin, which is no process of its own. The processes of
    the session carry the key SESSION."""
    protocol = command.protocol
    listed = getattr(protocol.user.server, "process", None)
    rows = [dict(row) for row in (listed or FALLBACK_PROCESSES)]
    listener = next(
        (
            int(row["PID"])
            for row in rows
            if "sshd" in comm_of(str(row.get("COMMAND", "")))
        ),
        1,
    )
    for row in rows:
        row.setdefault("PPID", parent_of(row))

    user = str(command.user["username"])
    tty = terminal_of(command)
    shell = protocol.cmdstack[0] if protocol.cmdstack else command.shell
    shell_pid = int(getattr(shell, "pid", command.ppid))
    sshd_pid = int(getattr(shell, "ppid", shell_pid - 1))
    # The SSH server process and the shell started at the login, the command
    # itself starts as it runs.
    login = time.strftime("%H:%M", time.localtime(protocol.logintime))
    execcmd = getattr(protocol, "execcmd", None)
    shell_line = "-bash" if execcmd is None else f"bash -c {execcmd}"
    where = "notty" if tty == "?" else tty
    session = [
        (sshd_pid, listener, "root", "?", "Ss", 14904, 8960, login, f"sshd: {user}@{where}"),
        (shell_pid, sshd_pid, user, tty, "Ss", 8168, 4864, login, shell_line),
    ]  # fmt: skip
    if own is not None:
        running = "R+" if tty != "?" else "R"
        now = time.strftime("%H:%M")
        session.append((command.pid, command.ppid, user, tty, running, 8108, 4344, now, own))  # fmt: skip
    for pid, ppid, owner, terminal, stat, vsz, rss, started, line in session:
        rows.append(
            {
                "PID": pid,
                "PPID": ppid,
                "USER": owner,
                "TTY": terminal,
                "STAT": stat,
                "VSZ": vsz * 1024,
                "RSS": rss * 1024,
                "MEM": 0.1,
                "START": started,
                "COMMAND": line,
                "SESSION": True,
            }
        )
    return rows


class Command_ps(HoneyPotCommand):
    def call(self) -> None:
        self.everyone = False  # -e, -A: every process
        self.with_tty = False  # a: the processes of all users on a terminal
        self.without_tty = False  # x: also the ones without a terminal
        self.not_leaders: str = ""  # -a, -d: all but session leaders
        self.this_tty = False  # T
        self.running = False  # r
        self.pids: list[int] | None = None
        self.users: list[str] | None = None
        self.names: list[str] | None = None
        self.bsd = False
        self.layout = ""  # "user" for u, "full" for -f, "extra" for -F
        self.header = True
        self.wide = 0
        self.columns_given: int | None = None
        try:
            if self.parse(list(self.args)):
                return
        except UsageError as err:
            self.errorWrite(f"error: {err}\n{USAGE}")
            self.exit_code = 1
            return

        rows = self.select(self.processes())
        lines = [self.title()] if self.header else []
        lines.extend(self.line(row) for row in rows)
        width = self.width()
        for line in lines:
            self.write(f"{line[:width] if width else line}\n")
        if not rows:
            self.exit_code = 1

    # -- options --------------------------------------------------------------

    def parse(self, args: list[str]) -> bool:
        """Read the options. Returns True when ps has printed a text and is
        done."""
        while args:
            arg = args.pop(0)
            if arg.startswith("--"):
                if self.long_option(arg, args):
                    return True
            elif arg.startswith("-") and len(arg) > 1:
                # "ps -aux" asks for the user "x"; procps reads it the way it
                # was meant when there is no such user.
                if "x" in arg:
                    self.bsd_options(arg[1:], args)
                else:
                    self.dash_options(arg[1:], args)
            elif is_number(arg[:1]):
                self.bsd = True
                self.add_pids(arg)
            else:
                self.bsd_options(arg, args)
        return False

    def long_option(self, arg: str, args: list[str]) -> bool:
        name, _, value = arg.partition("=")
        if name == "--version":
            self.write(VERSION)
            return True
        if name == "--help":
            self.write(USAGE)
            return True
        if name in LONG_NO_HEADER:
            self.header = False
        elif name in LONG_COLUMNS:
            self.set_columns(value or next_word(args))
        elif name in LONG_LISTS:
            self.take_list(LONG_LISTS[name], value or next_word(args))
        elif name in LONG_IGNORED_LISTS:
            if not value and args:
                args.pop(0)
        elif name not in LONG_IGNORED:
            raise UsageError(BAD_LONG)
        return False

    def set_columns(self, value: str) -> None:
        if not is_number(value):
            raise UsageError(BAD_COLUMNS)
        self.columns_given = int(value)

    def list_value(self, letters: str, index: int, args: list[str]) -> str:
        """The list an option takes: the rest of the word, or the next one."""
        rest = letters[index + 1 :]
        if rest:
            return rest
        if not args:
            raise UsageError(BAD_LIST)
        return args.pop(0)

    def dash_options(self, letters: str, args: list[str]) -> None:
        self.letter_options(
            letters, args, DASH_LISTS + DASH_IGNORED_LISTS, self.dash_option
        )

    def bsd_options(self, letters: str, args: list[str]) -> None:
        self.bsd = True
        self.letter_options(
            letters, args, BSD_LISTS + BSD_IGNORED_LISTS, self.bsd_option
        )

    def letter_options(
        self,
        letters: str,
        args: list[str],
        lists: str,
        option: Callable[[str], None],
    ) -> None:
        """Read a word of option letters. An option that takes a list ends
        the word: the list is the rest of it, or the next word."""
        for index, letter in enumerate(letters):
            if letter in lists:
                self.take_list(letter, self.list_value(letters, index, args))
                return
            option(letter)

    def dash_option(self, letter: str) -> None:
        """An option letter without a list, in the notation with a dash."""
        if letter in "eA":
            self.everyone = True
        elif letter in "ad":
            self.not_leaders = letter
        elif letter == "f":
            self.layout = self.layout or "full"
        elif letter == "F":
            self.layout = "extra"
        elif letter == "w":
            self.wide += 1
        elif letter not in DASH_IGNORED:
            raise UsageError(BAD_DASH)

    def bsd_option(self, letter: str) -> None:
        """An option letter without a list, in the notation without a dash."""
        if letter == "a":
            self.with_tty = True
        elif letter == "x":
            self.without_tty = True
        elif letter == "u":
            self.layout = "user"
        elif letter == "w":
            self.wide += 1
        elif letter == "h":
            self.header = False
        elif letter == "T":
            self.this_tty = True
        elif letter == "r":
            self.running = True
        elif letter not in BSD_IGNORED:
            raise UsageError(BAD_BSD)

    def take_list(self, letter: str, value: str) -> None:
        """Keep the list of an option: process IDs for p, users for U and u,
        command names for C. The lists of the other options are ignored."""
        if letter == "p":
            self.add_pids(value)
        elif letter in "Uu":
            self.add_users(value)
        elif letter == "C":
            self.names = [*(self.names or []), *split_list(value)]

    def add_users(self, text: str) -> None:
        self.users = [*(self.users or []), *split_list(text)]

    def add_pids(self, text: str) -> None:
        items = split_list(text)
        if not items or not all(is_number(item) for item in items):
            raise UsageError(BAD_PIDS)
        self.pids = [*(self.pids or []), *(int(item) for item in items)]

    # -- data -----------------------------------------------------------------

    def tty(self) -> str:
        return terminal_of(self)

    def processes(self) -> list[dict[str, Any]]:
        return machine_processes(self, " ".join(["ps", *self.args]))

    def select(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        user = str(self.user["username"])
        tty = self.tty()
        chosen = [row for row in rows if self.wanted(row, user, tty)]
        if self.running:
            chosen = [row for row in chosen if str(row.get("STAT", "")).startswith("R")]
        chosen.sort(key=lambda row: int(row["PID"]))
        return chosen

    def wanted(self, row: dict[str, Any], user: str, tty: str) -> bool:
        """Whether the options select a process, for ``user`` on ``tty``."""
        row_tty = str(row.get("TTY", "?"))
        leader = "s" in str(row.get("STAT", ""))
        if self.pids is not None or self.users is not None or self.names:
            return self.listed(row)
        if self.everyone or (self.with_tty and self.without_tty):
            return True
        if self.not_leaders == "d":
            return not leader
        if self.not_leaders == "a":
            return not leader and row_tty != "?"
        if self.with_tty:
            return row_tty != "?"
        return self.own_selected(row, user, tty)

    def own_selected(self, row: dict[str, Any], user: str, tty: str) -> bool:
        """The selection without a, e or a list: the processes of ``user`` on
        ``tty``; in the notation without a dash on any terminal, and with x
        all of them."""
        mine = str(row.get("USER", "root")) == user
        row_tty = str(row.get("TTY", "?"))
        if self.without_tty and not self.this_tty:
            return mine
        if self.bsd and not self.this_tty:
            return mine and row_tty != "?"
        if self.bsd and tty == "?":
            # "ps T" asks for the processes of this terminal; a command
            # without one has none. Plain "ps" lists the ones without.
            return False
        return mine and row_tty == tty

    def listed(self, row: dict[str, Any]) -> bool:
        """Whether a process is one the lists of process IDs, users and
        command names name."""
        return (
            int(row["PID"]) in (self.pids or [])
            or str(row.get("USER", "root")) in (self.users or [])
            or comm_of(str(row.get("COMMAND", ""))) in (self.names or [])
        )

    # -- output ---------------------------------------------------------------

    def writes_to_terminal(self) -> bool:
        """Whether the output goes to the terminal of the session, not into
        a pipe, a file or a command substitution."""
        targets = getattr(self.pp, "targets", None) or {}
        kind = targets.get(1, (FD_TERMINAL,))[0]
        return self.tty() != "?" and kind == FD_TERMINAL

    def width(self) -> int:
        """The width lines are cut to, 0 for no limit. Output that does not
        go to a terminal is not cut; on one, w widens to 132 columns and ww
        lifts the limit."""
        if self.columns_given is not None:
            return self.columns_given
        if self.wide > 1 or not self.writes_to_terminal():
            return 0
        if self.wide == 1:
            return 132
        try:
            return max(1, int(self.environ["COLUMNS"]))
        except (KeyError, ValueError):
            return 80

    def title(self) -> str:
        if self.layout == "user":
            return (
                "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME "
                "COMMAND"
            )
        if self.layout == "extra":
            return (
                "UID          PID    PPID  C    SZ   RSS PSR STIME TTY          TIME "
                "CMD"
            )
        if self.layout == "full":
            return "UID          PID    PPID  C STIME TTY          TIME CMD"
        if self.bsd:
            return "    PID TTY      STAT   TIME COMMAND"
        return "    PID TTY          TIME CMD"

    def line(self, row: dict[str, Any]) -> str:
        pid = int(row["PID"])
        user = str(row.get("USER", "root"))
        if len(user) > 8:
            user = user[:7] + "+"
        tty = str(row.get("TTY", "?"))
        stat = str(row.get("STAT", "S")) or "S"
        start = str(row.get("START", "Jan01"))[:5]
        spent = float(row.get("TIME", 0.0))
        command = str(row.get("COMMAND", "")).strip()
        vsz = int(row.get("VSZ", 0)) // 1024
        rss = int(row.get("RSS", 0)) // 1024
        share = int(float(row.get("CPU", 0.0)))
        if self.layout == "user":
            return (
                f"{user:<8} {pid:>7} {float(row.get('CPU', 0.0)):4.1f} "
                f"{float(row.get('MEM', 0.0)):4.1f} {vsz:>6} {rss:>5} {tty:<8} "
                f"{stat:<4} {start:<5} {clock(spent, hours=False):>6} {command}"
            )
        if self.layout == "extra":
            return (
                f"{user:<8} {pid:>7} {int(row['PPID']):>7} {share:>2} {vsz // 4:>5} "
                f"{rss:>5} {pid % 2:>3} {start:>5} {tty:<8} "
                f"{clock(spent, hours=True)} {command}"
            )
        if self.layout == "full":
            return (
                f"{user:<8} {pid:>7} {int(row['PPID']):>7} {share:>2} {start:>5} "
                f"{tty:<8} {clock(spent, hours=True)} {command}"
            )
        if self.bsd:
            return (
                f"{pid:>7} {tty:<8} {stat:<4} {clock(spent, hours=False):>6} {command}"
            )
        return f"{pid:>7} {tty:<8} {clock(spent, hours=True)} {comm_of(command)}"


commands["/bin/ps"] = Command_ps
commands["ps"] = Command_ps
