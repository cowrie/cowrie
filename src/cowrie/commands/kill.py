# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
kill, pkill, pgrep and killall on the process list ps prints.

A signal that ends a process takes it off the process list of the
connection, so ps and top no longer show it. The first process, kernel
threads and the processes of the session itself take a signal and stay.
Messages and exit statuses are those of bash 5.2, procps-ng 4.0.2 and
psmisc 23.6 on Debian 12.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cowrie.commands.ps import comm_of, machine_processes, next_word
from cowrie.shell import matching
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

# Signal names by number, 1 to 31.
SIGNALS = (
    "HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT "
    "CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS"
).split()
# Other names the tools take for a number.
ALIASES = {"POLL": 29, "IOT": 6, "CLD": 17}
# Signals that do not end a process: the test for existence, and the ones a
# process ignores or is stopped and continued by.
HARMLESS = {0, 17, 18, 19, 20, 21, 22, 23, 28}

# Options several of the commands take.
VERSION_OPTIONS = ("-V", "--version")
HELP_OPTIONS = ("-h", "--help")
LIST_OPTIONS = ("-l", "--list")
SIGNAL_OPTIONS = ("-s", "--signal")
QUEUE_OPTIONS = ("-q", "--queue")

BASH_USAGE = (
    "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | jobspec ... "
    "or kill -l [sigspec]\n"
)
KILL_USAGE = """
Usage:
 kill [options] <pid> [...]

Options:
 <pid> [...]            send signal to every <pid> listed
 -<signal>, -s, --signal <signal>
                        specify the <signal> to be sent
 -q, --queue <value>    integer value to be sent with the signal
 -l, --list=[<signal>]  list all signal names, or convert one to a name
 -L, --table            list all signal names in a nice table

 -h, --help     display this help and exit
 -V, --version  output version information and exit

For more details see kill(1).
"""
KILL_NAMES = """HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT
CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH POLL PWR SYS
"""
KILL_TABLE = """ 1 HUP      2 INT      3 QUIT     4 ILL      5 TRAP     6 ABRT     7 BUS
 8 FPE      9 KILL    10 USR1    11 SEGV    12 USR2    13 PIPE    14 ALRM
15 TERM    16 STKFLT  17 CHLD    18 CONT    19 STOP    20 TSTP    21 TTIN
22 TTOU    23 URG     24 XCPU    25 XFSZ    26 VTALRM  27 PROF    28 WINCH
29 POLL    30 PWR     31 SYS     
"""
# What kill of procps prints for an option that only prints.
KILL_TEXTS = {
    **dict.fromkeys(VERSION_OPTIONS, "kill from procps-ng 4.0.2\n"),
    **dict.fromkeys(HELP_OPTIONS, KILL_USAGE),
    **dict.fromkeys(("-L", "--table"), KILL_TABLE),
}
PKILL_USAGE = """
Usage:
 pkill [options] <pattern>

Options:
 -<sig>, --signal <sig>    signal to send (either number or name)
 -q, --queue <value>       integer value to be sent with the signal
 -e, --echo                display what is killed
 -c, --count               count of matching processes
 -f, --full                use full process name to match
 -g, --pgroup <PGID,...>   match listed process group IDs
 -G, --group <GID,...>     match real group IDs
 -i, --ignore-case         match case insensitively
 -n, --newest              select most recently started
 -o, --oldest              select least recently started
 -O, --older <seconds>     select where older than seconds
 -P, --parent <PPID,...>   match only child processes of the given parent
 -s, --session <SID,...>   match session IDs
 -t, --terminal <tty,...>  match by controlling terminal
 -u, --euid <ID,...>       match by effective IDs
 -U, --uid <ID,...>        match by real IDs
 -x, --exact               match exactly with the command name
 -F, --pidfile <file>      read PIDs from file
 -L, --logpidfile          fail if PID file is not locked
 -r, --runstates <state>   match runstates [D,S,Z,...]
 -A, --ignore-ancestors    exclude our ancestors from results
 --cgroup <grp,...>        match by cgroup v2 names
 --ns <PID>                match the processes that belong to the same
                           namespace as <pid>
 --nslist <ns,...>         list which namespaces will be considered for
                           the --ns option.
                           Available namespaces: ipc, mnt, net, pid, user, uts

 -h, --help     display this help and exit
 -V, --version  output version information and exit

For more details see pgrep(1).
"""
PGREP_USAGE = """
Usage:
 pgrep [options] <pattern>

Options:
 -d, --delimiter <string>  specify output delimiter
 -l, --list-name           list PID and process name
 -a, --list-full           list PID and full command line
 -v, --inverse             negates the matching
 -w, --lightweight         list all TID
 -c, --count               count of matching processes
 -f, --full                use full process name to match
 -g, --pgroup <PGID,...>   match listed process group IDs
 -G, --group <GID,...>     match real group IDs
 -i, --ignore-case         match case insensitively
 -n, --newest              select most recently started
 -o, --oldest              select least recently started
 -O, --older <seconds>     select where older than seconds
 -P, --parent <PPID,...>   match only child processes of the given parent
 -s, --session <SID,...>   match session IDs
 -t, --terminal <tty,...>  match by controlling terminal
 -u, --euid <ID,...>       match by effective IDs
 -U, --uid <ID,...>        match by real IDs
 -x, --exact               match exactly with the command name
 -F, --pidfile <file>      read PIDs from file
 -L, --logpidfile          fail if PID file is not locked
 -r, --runstates <state>   match runstates [D,S,Z,...]
 -A, --ignore-ancestors    exclude our ancestors from results
 --cgroup <grp,...>        match by cgroup v2 names
 --ns <PID>                match the processes that belong to the same
                           namespace as <pid>
 --nslist <ns,...>         list which namespaces will be considered for
                           the --ns option.
                           Available namespaces: ipc, mnt, net, pid, user, uts

 -h, --help     display this help and exit
 -V, --version  output version information and exit

For more details see pgrep(1).
"""
KILLALL_USAGE = """Usage: killall [OPTION]... [--] NAME...
       killall -l, --list
       killall -V, --version

  -e,--exact          require exact match for very long names
  -I,--ignore-case    case insensitive process name match
  -g,--process-group  kill process group instead of process
  -y,--younger-than   kill processes younger than TIME
  -o,--older-than     kill processes older than TIME
  -i,--interactive    ask for confirmation before killing
  -l,--list           list all known signal names
  -q,--quiet          don't print complaints
  -r,--regexp         interpret NAME as an extended regular expression
  -s,--signal SIGNAL  send this signal instead of SIGTERM
  -u,--user USER      kill only process(es) running as USER
  -v,--verbose        report if the signal was successfully sent
  -V,--version        display version information
  -w,--wait           wait for processes to die
  -n,--ns PID         match processes that belong to the same namespaces
                      as PID
  -Z,--context REGEXP kill only process(es) having context
                      (must precede other arguments)

"""
KILLALL_VERSION = """killall (PSmisc) 23.6
Copyright (C) 1993-2022 Werner Almesberger and Craig Small

PSmisc comes with ABSOLUTELY NO WARRANTY.
This is free software, and you are welcome to redistribute it under
the terms of the GNU General Public License.
For more information about these matters, see the files named COPYING.
"""


def realtime_name(number: int) -> str:
    if number <= 49:
        return "RTMIN" if number == 34 else f"RTMIN+{number - 34}"
    return "RTMAX" if number == 64 else f"RTMAX-{64 - number}"


def signal_name(number: int) -> str | None:
    """The name of a signal number, without SIG."""
    if 1 <= number <= 31:
        return SIGNALS[number - 1]
    if 34 <= number <= 64:
        return realtime_name(number)
    return None


def signal_number(text: str) -> int | None:
    """The number of a signal given as a number or as a name, with or without
    SIG, in either case. None for anything else."""
    if text.isdigit():
        return int(text) if int(text) <= 64 else None
    name = text.upper().removeprefix("SIG")
    if name in SIGNALS:
        return SIGNALS.index(name) + 1
    if name in ALIASES:
        return ALIASES[name]
    for number in range(34, 65):
        if name == realtime_name(number):
            return number
    return None


def bash_signal_table() -> str:
    """What the builtin prints for kill -l."""
    out = []
    numbers = [*range(1, 32), *range(34, 65)]
    for column, number in enumerate(numbers, start=1):
        out.append(f"{number:2d}) SIG{signal_name(number)}")
        out.append("\n" if column % 5 == 0 else "\t")
    if len(numbers) % 5:
        out.append("\n")
    return "".join(out)


def bash_list_entry(arg: str) -> str | None:
    """What the builtin prints for an argument of kill -l: the name of a
    signal number, or of the signal that ended a process with this exit
    status, and the number of a signal name. None for anything else."""
    if arg.isdigit():
        number = int(arg) - 128 if int(arg) > 128 else int(arg)
        return signal_name(number)
    found = signal_number(arg)
    return None if found is None else str(found)


def is_pid_argument(arg: str) -> bool:
    """Whether an argument is a process ID, or a negative one for a process
    group."""
    return arg.lstrip("-").isdigit() and arg.count("-") <= 1


def pattern_hit(
    compiled: matching.Pattern[str] | None, subject: str, flags: set[str]
) -> bool:
    """Whether the pattern of pgrep is found in the name or command line, all
    of it with -x. Without a pattern every process is a hit."""
    if compiled is None:
        return True
    found = compiled.search(subject)
    if found is None:
        return False
    return "x" not in flags or found.group(0) == subject


def program_of(line: str) -> str:
    """The name of the program file a command line starts, "" for a kernel
    thread: pidof compares it in full, where ps cuts it to 15 characters."""
    words = line.strip().split()
    if not words or words[0].startswith("["):
        return ""
    return words[0].lstrip("-").rstrip(":").rsplit("/", 1)[-1]


class ProcessCommand(HoneyPotCommand):
    """A command that looks processes up and signals them."""

    def processes(self, own: str | None) -> list[dict[str, Any]]:
        return machine_processes(self, own)

    def lookup(self, rows: list[dict[str, Any]], pid: int) -> dict[str, Any] | None:
        """The process with this ID. One that only has a folder in /proc
        exists as well; it takes signals and stays."""
        for row in rows:
            if int(row["PID"]) == pid:
                return row
        if pid > 0 and self.fs.exists(f"/proc/{pid}"):
            return {"PID": pid, "USER": "root", "COMMAND": "", "SESSION": True}
        return None

    def may_signal(self, row: dict[str, Any]) -> bool:
        user = str(self.user["username"])
        return user == "root" or str(row.get("USER", "root")) == user

    def target(
        self, rows: list[dict[str, Any]], arg: str
    ) -> tuple[dict[str, Any] | None, str]:
        """The process a process ID names, or None and why it cannot take a
        signal. A negative number names a process group, which is the group
        of the process with that ID."""
        row = self.lookup(rows, abs(int(arg)))
        if row is None:
            return None, "No such process"
        if not self.may_signal(row):
            return None, "Operation not permitted"
        return row, ""

    def signal(self, row: dict[str, Any], number: int) -> None:
        """Deliver a signal: one that ends a process takes it off the process
        list of the connection."""
        line = str(row.get("COMMAND", "")).strip()
        if (
            number in HARMLESS
            or row.get("SESSION")
            or int(row["PID"]) == 1
            or (line.startswith("[") and line.endswith("]"))
        ):
            return
        listed = getattr(self.protocol.user.server, "process", None)
        if listed:
            listed[:] = [one for one in listed if int(one["PID"]) != int(row["PID"])]

    def known_users(self) -> set[str]:
        try:
            passwd = self.fs.file_contents("/etc/passwd").decode(errors="replace")
        except (FileNotFound, FileNotFoundError):
            return {"root"}
        return {line.split(":", 1)[0] for line in passwd.splitlines() if ":" in line}


class Command_kill(ProcessCommand):
    """kill: the builtin of bash under its bare name, the program of procps
    under a path."""

    def call(self) -> None:
        argv0 = str(getattr(self.pp, "argv0", None) or "kill")
        if "/" in argv0:
            self.program(argv0)
        else:
            self.builtin()

    # -- bash -----------------------------------------------------------------

    def complain(self, text: str) -> None:
        self.errorWrite(f"{self.shell.error_prefix()}kill: {text}\n")

    def invalid_signal(self, text: str) -> None:
        self.complain(f"{text}: invalid signal specification")
        self.exit_code = 1

    def builtin(self) -> None:
        args = list(self.args)
        if args and args[0] in ("-l", "-L"):
            self.builtin_list(args[1:])
            return
        chosen = self.builtin_signal(args)
        if chosen is None:
            return
        number, args = chosen
        if args and args[0] == "--":
            args = args[1:]
        if not args:
            self.errorWrite(BASH_USAGE)
            self.exit_code = 2
            return
        self.builtin_deliver(args, number)

    def builtin_signal(self, args: list[str]) -> tuple[int, list[str]] | None:
        """The signal the options name and the arguments after them; None
        after a complaint."""
        if not args:
            return 15, args
        if args[0] in ("-s", "-n"):
            return self.builtin_signal_value(args)
        if args[0] == "--":
            return 15, args[1:]
        if args[0].startswith("-") and len(args[0]) > 1:
            found = signal_number(args[0][1:])
            if found is None:
                self.invalid_signal(args[0][1:])
                return None
            return found, args[1:]
        return 15, args

    def builtin_signal_value(self, args: list[str]) -> tuple[int, list[str]] | None:
        """The signal -s names by name or number, or -n by number."""
        if len(args) < 2:
            self.complain(f"{args[0]}: option requires an argument")
            self.exit_code = 1
            return None
        found = signal_number(args[1])
        if found is None or (args[0] == "-n" and not args[1].isdigit()):
            self.invalid_signal(args[1])
            return None
        return found, args[2:]

    def builtin_deliver(self, args: list[str], number: int) -> None:
        rows = self.processes(None)
        delivered = False
        for arg in args:
            if arg.startswith("%"):
                self.complain(f"{arg}: no such job")
                continue
            if not is_pid_argument(arg):
                self.complain(f"{arg}: arguments must be process or job IDs")
                continue
            row, problem = self.target(rows, arg)
            if row is None:
                self.complain(f"({arg}) - {problem}")
                continue
            self.signal(row, number)
            delivered = True
        self.exit_code = 0 if delivered else 1

    def builtin_list(self, args: list[str]) -> None:
        if not args:
            self.write(bash_signal_table())
            return
        for arg in args:
            entry = bash_list_entry(arg)
            if entry is None:
                self.invalid_signal(arg)
            else:
                self.write(f"{entry}\n")

    # -- procps ---------------------------------------------------------------

    def program(self, name: str) -> None:
        chosen = self.program_options(name)
        if chosen is None:
            return
        number, pids = chosen
        if not pids:
            self.errorWrite(KILL_USAGE)
            self.exit_code = 1
            return

        rows = self.processes(" ".join([name, *self.args]))
        for arg in pids:
            if not is_pid_argument(arg):
                self.errorWrite(f"{name}: failed to parse argument: '{arg}'\n")
                self.exit_code = 1
                return
            row, problem = self.target(rows, arg)
            if row is None:
                self.errorWrite(f"{name}: ({arg}): {problem}\n")
                self.exit_code = 1
            else:
                self.signal(row, number)

    def program_options(self, name: str) -> tuple[int, list[str]] | None:
        """The signal and the process IDs the arguments name. None when kill
        has printed a text or a complaint and is done."""
        args = list(self.args)
        number = 15
        pids: list[str] = []
        while args:
            arg = args.pop(0)
            if self.program_text(name, arg, args):
                return None
            if arg == "--":
                pids.extend(args)
                break
            if arg in SIGNAL_OPTIONS or arg in QUEUE_OPTIONS:
                found = self.program_value(name, arg, next_word(args), number)
            elif arg.startswith("-") and len(arg) > 1 and not pids:
                found = self.program_signal(name, arg)
            else:
                pids.append(arg)
                continue
            if found is None:
                return None
            number = found
        return number, pids

    def program_text(self, name: str, arg: str, args: list[str]) -> bool:
        """Print what an option that only prints asks for: the version, the
        help, the table or the list of signals. False for any other
        argument."""
        text = KILL_TEXTS.get(arg)
        if text is not None:
            self.write(text)
            return True
        if arg in LIST_OPTIONS or arg.startswith("--list="):
            self.program_list(name, arg.partition("=")[2] or next_word(args))
            return True
        return False

    def program_value(self, name: str, arg: str, value: str, number: int) -> int | None:
        """The signal -s names, or for -q, which only needs a value, the one
        chosen before. None after a complaint."""
        found = signal_number(value) if arg in SIGNAL_OPTIONS else number
        if found is None or not value:
            self.errorWrite(f"{name}: unknown signal {value}\n{KILL_USAGE}")
            self.exit_code = 1
            return None
        return found

    def program_signal(self, name: str, arg: str) -> int | None:
        """The signal of -9 or -KILL. None after a complaint."""
        if arg[1:].isdigit():
            return int(arg[1:])
        found = signal_number(arg[1:])
        if found is None:
            self.errorWrite(f"{name}: invalid argument {arg[1]}\n{KILL_USAGE}")
            self.exit_code = 1
        return found

    def program_list(self, name: str, value: str) -> None:
        if not value:
            self.write(KILL_NAMES)
            return
        if value.isdigit():
            found_name = signal_name(int(value) & 127)
            if found_name is not None:
                self.write(f"{'POLL' if found_name == 'IO' else found_name}\n")
                return
        else:
            found = signal_number(value)
            if found is not None:
                self.write(f"{found}\n")
                return
        self.errorWrite(f"{name}: unknown signal name {value}\n")
        self.exit_code = 1


class Command_pgrep(ProcessCommand):
    """pgrep, and pkill, which signals what pgrep lists."""

    name = "pgrep"
    usage = PGREP_USAGE
    kills = False

    # Long options and the short ones they stand for.
    LONG = {  # noqa: RUF012
        "--full": "f", "--exact": "x", "--list-name": "l", "--list-full": "a",
        "--count": "c", "--ignore-case": "i", "--inverse": "v", "--newest": "n",
        "--oldest": "o", "--echo": "e", "--euid": "u", "--uid": "U",
        "--parent": "P", "--delimiter": "d", "--terminal": "t", "--pgroup": "g",
        "--group": "G", "--session": "s", "--older": "O", "--runstates": "r",
        "--pidfile": "F", "--lightweight": "w", "--logpidfile": "L",
        "--ignore-ancestors": "A",
    }  # fmt: skip
    FLAGS = "fxlacivnoewLA"
    VALUES = "uUPdtgGsOrF"

    def fail(self, text: str, status: int = 2, *, usage: bool = False) -> None:
        self.errorWrite(f"{self.name}: {text}\n")
        if usage:
            self.errorWrite(self.usage)
        else:
            self.errorWrite(f"Try `{self.name} --help' for more information.\n")
        self.exit_code = status

    def call(self) -> None:
        self.flags: set[str] = set()
        self.values: dict[str, str] = {}
        self.patterns: list[str] = []
        self.number = 15
        if not self.read_options(list(self.args)) or not self.check_criteria():
            return
        pattern = self.patterns[0] if self.patterns else None
        try:
            chosen = self.matches(pattern, self.flags, self.values)
        except matching.error:
            self.errorWrite(f"{self.name}: regex error: Invalid regular expression\n")
            self.exit_code = 2
            return
        self.act(chosen, self.flags, self.values, self.number)

    def read_options(self, args: list[str]) -> bool:
        """Read the options and the pattern. False when the command has
        printed a text or a complaint and is done."""
        first = True
        while args:
            arg = args.pop(0)
            if arg == "--":
                self.patterns.extend(args)
                break
            if not self.read_option(arg, args, first=first):
                return False
            first = False
        return True

    def read_option(self, arg: str, args: list[str], *, first: bool) -> bool:
        """Read one argument; False when the command is done."""
        if arg in VERSION_OPTIONS:
            self.write(f"{self.name} from procps-ng 4.0.2\n")
            return False
        if arg in HELP_OPTIONS:
            self.write(self.usage)
            return False
        if self.kills and arg == "--signal":
            return self.set_signal(next_word(args))
        if arg.startswith("--"):
            return self.long_option(arg, args)
        if arg.startswith("-") and len(arg) > 1:
            # "pkill -9" and "pkill -KILL": a signal comes first.
            number = signal_number(arg[1:]) if self.kills and first else None
            if number is not None:
                self.number = number
                return True
            return self.short_options(arg[1:], args)
        self.patterns.append(arg)
        return True

    def set_signal(self, text: str) -> bool:
        found = signal_number(text)
        if found is None:
            self.fail("unknown signal", 1)
            return False
        self.number = found
        return True

    def long_option(self, arg: str, args: list[str]) -> bool:
        name, _, value = arg.partition("=")
        letter = self.LONG.get(name)
        if letter is None:
            self.fail(f"unrecognized option '{name}'", usage=True)
            return False
        if letter in self.VALUES:
            self.values[letter] = value or next_word(args)
        else:
            self.flags.add(letter)
        return True

    def short_options(self, letters: str, args: list[str]) -> bool:
        for index, letter in enumerate(letters):
            if letter in self.VALUES:
                rest = letters[index + 1 :]
                self.values[letter] = rest or next_word(args)
                return True
            if letter not in self.FLAGS:
                self.fail(f"invalid option -- '{letter}'", usage=True)
                return False
            self.flags.add(letter)
        return True

    def check_criteria(self) -> bool:
        """Whether the options and the pattern say what to look for; complains
        when not."""
        if "F" in self.values:
            self.fail("pidfile not valid", 1)
            return False
        if len(self.patterns) > 1:
            self.fail("only one pattern can be provided")
            return False
        if not self.patterns and not self.values:
            self.fail("no matching criteria specified")
            return False
        user = self.unknown_user()
        if user is not None:
            self.errorWrite(f"{self.name}: invalid user name: {user}\n")
            self.exit_code = 2
            return False
        return True

    def unknown_user(self) -> str | None:
        """The first user -u or -U names that the machine does not know."""
        for letter in "uU":
            for user in self.values.get(letter, "").replace(",", " ").split():
                if not user.isdigit() and user not in self.known_users():
                    return user
        return None

    def matches(
        self, pattern: str | None, flags: set[str], values: dict[str, str]
    ) -> list[dict[str, Any]]:
        own = " ".join([self.name, *self.args])
        rows = [row for row in self.processes(own) if int(row["PID"]) != self.pid]
        compiled = None
        if pattern is not None:
            budget = matching.MatchBudget()
            compiled = budget.compile(
                pattern, matching.IGNORECASE if "i" in flags else 0
            )
        users = {
            user
            for letter in "uU"
            for user in values.get(letter, "").replace(",", " ").split()
        }
        parents = {
            int(pid) for pid in values.get("P", "").replace(",", " ").split() if pid.isdigit()
        }  # fmt: skip
        chosen = [
            row
            for row in rows
            if self.selects(row, compiled, flags, users, parents) != ("v" in flags)
        ]
        chosen.sort(key=lambda row: int(row["PID"]))
        if chosen and "n" in flags:
            chosen = chosen[-1:]
        elif chosen and "o" in flags:
            chosen = chosen[:1]
        return chosen

    @staticmethod
    def selects(
        row: dict[str, Any],
        compiled: matching.Pattern[str] | None,
        flags: set[str],
        users: set[str],
        parents: set[int],
    ) -> bool:
        """Whether a process matches the pattern, the users and the parents."""
        line = str(row.get("COMMAND", "")).strip()
        kernel = line.startswith("[") and line.endswith("]")
        # A kernel thread has no command line; its name stands for it.
        subject = line if "f" in flags and not kernel else comm_of(line)
        named = pattern_hit(compiled, subject, flags)
        owned = not users or str(row.get("USER", "root")) in users
        child = not parents or int(row.get("PPID", 1)) in parents
        return named and owned and child

    def act(
        self,
        chosen: list[dict[str, Any]],
        flags: set[str],
        values: dict[str, str],
        number: int,
    ) -> None:
        if "c" in flags:
            self.write(f"{len(chosen)}\n")
        elif chosen:
            lines = []
            for row in chosen:
                line = str(row.get("COMMAND", "")).strip()
                if "a" in flags:
                    lines.append(f"{row['PID']} {line}")
                elif "l" in flags:
                    lines.append(f"{row['PID']} {comm_of(line)}")
                else:
                    lines.append(str(row["PID"]))
            self.write(values.get("d", "\n").join(lines) + "\n")
        if not chosen:
            self.exit_code = 1


class Command_pkill(Command_pgrep):
    name = "pkill"
    usage = PKILL_USAGE
    kills = True

    def act(
        self,
        chosen: list[dict[str, Any]],
        flags: set[str],
        values: dict[str, str],
        number: int,
    ) -> None:
        if "c" in flags:
            self.write(f"{len(chosen)}\n")
        for row in chosen:
            if not self.may_signal(row):
                self.errorWrite(
                    f"pkill: killing pid {row['PID']} failed: Operation not permitted\n"
                )
                continue
            if "e" in flags:
                name = comm_of(str(row.get("COMMAND", "")))
                self.write(f"{name} killed (pid {row['PID']})\n")
            self.signal(row, number)
        if not chosen:
            self.exit_code = 1


class Command_killall(ProcessCommand):
    # Long options and the flags they stand for.
    LONG = {  # noqa: RUF012
        "--exact": "e", "--ignore-case": "I", "--quiet": "q", "--regexp": "r",
        "--verbose": "v", "--wait": "w", "--process-group": "g",
        "--interactive": "i",
    }  # fmt: skip
    FLAGS = "eIgiqrvw"

    def call(self) -> None:
        self.flags: set[str] = set()
        self.names: list[str] = []
        self.users: set[str] = set()
        self.number = 15
        if not self.read_options(list(self.args)):
            return
        if not self.names:
            self.errorWrite(KILLALL_USAGE)
            self.exit_code = 1
            return

        own = " ".join(["killall", *self.args])
        rows = [row for row in self.processes(own) if int(row["PID"]) != self.pid]
        budget = matching.MatchBudget()
        for name in self.names:
            try:
                chosen = [
                    row for row in rows if self.named(row, name, self.flags, budget)
                ]
            except matching.error:
                self.errorWrite(f"killall: Bad regular expression: {name}\n")
                self.exit_code = 1
                return
            self.kill_named(name, chosen)

    def read_options(self, args: list[str]) -> bool:
        """Read the options and the names. False when killall has printed a
        text or a complaint and is done."""
        while args:
            arg = args.pop(0)
            if arg == "--":
                self.names.extend(args)
                break
            if not self.read_option(arg, args):
                return False
        return True

    def read_option(self, arg: str, args: list[str]) -> bool:
        """Read one argument; False when killall is done."""
        if arg in LIST_OPTIONS:
            self.write(KILL_NAMES)
            return False
        if arg in VERSION_OPTIONS:
            self.errorWrite(KILLALL_VERSION)
            return False
        if arg in ("-u", "--user"):
            self.users.add(next_word(args))
            return True
        if arg in SIGNAL_OPTIONS:
            return self.set_signal(next_word(args))
        if arg.startswith("--"):
            return self.long_option(arg)
        if arg.startswith("-") and len(arg) > 1:
            return self.short_options(arg[1:])
        self.names.append(arg)
        return True

    def long_option(self, arg: str) -> bool:
        letter = self.LONG.get(arg)
        if letter is None:
            self.errorWrite(KILLALL_USAGE)
            self.exit_code = 1
            return False
        self.flags.add(letter)
        return True

    def short_options(self, letters: str) -> bool:
        """Flags such as -qv, or a signal such as -9 or -KILL."""
        if all(letter in self.FLAGS for letter in letters):
            self.flags.update(letters)
            return True
        return self.set_signal(letters)

    def set_signal(self, text: str) -> bool:
        found = signal_number(text)
        if found is None:
            self.unknown_signal(text)
            return False
        self.number = found
        return True

    def unknown_signal(self, text: str) -> None:
        self.errorWrite(f"{text}: unknown signal; killall -l lists signals.\n")
        self.exit_code = 1

    def kill_named(self, name: str, chosen: list[dict[str, Any]]) -> None:
        """Signal the processes chosen for a name; complain when there is
        none, or none that may be signalled."""
        if self.users:
            chosen = [
                row for row in chosen if str(row.get("USER", "root")) in self.users
            ]
        done = 0
        for row in chosen:
            label = f"{comm_of(str(row.get('COMMAND', '')))}({row['PID']})"
            if not self.may_signal(row):
                self.errorWrite(f"{label}: Operation not permitted\n")
                continue
            self.signal(row, self.number)
            done += 1
            if "v" in self.flags:
                self.errorWrite(f"Killed {label} with signal {self.number}\n")
        if not done:
            if "q" not in self.flags:
                self.errorWrite(f"{name}: no process found\n")
            self.exit_code = 1

    @staticmethod
    def named(
        row: dict[str, Any], name: str, flags: set[str], budget: matching.MatchBudget
    ) -> bool:
        line = str(row.get("COMMAND", "")).strip()
        comm = comm_of(line)
        if "r" in flags:
            pattern = budget.compile(name, matching.IGNORECASE if "I" in flags else 0)
            return pattern.search(comm) is not None
        # A name with a slash is the path of the program file.
        subject = line.split()[0] if "/" in name and line.split() else comm
        wanted = name if "/" in name else name[:15]
        if "I" in flags:
            return subject.lower() == wanted.lower()
        return subject == wanted


class Command_pidof(ProcessCommand):
    """pidof of sysvinit-utils: the process IDs of the programs named, the
    newest first."""

    def call(self) -> None:
        self.single = False
        self.separator = " "
        self.omit: set[str] = set()
        names = self.read_options(list(self.args))

        rows = [row for row in self.processes("pidof") if int(row["PID"]) != self.pid]
        found: list[str] = []
        for name in names:
            wanted = name.rsplit("/", 1)[-1]
            pids = [
                int(row["PID"])
                for row in rows
                if program_of(str(row.get("COMMAND", ""))) == wanted
                and str(row["PID"]) not in self.omit
            ]
            found.extend(str(pid) for pid in sorted(pids, reverse=True))
        if self.single:
            found = found[:1]
        if found:
            self.write(self.separator.join(found) + "\n")
        else:
            self.exit_code = 1

    def read_options(self, args: list[str]) -> list[str]:
        """Read the options; returns the names of the programs."""
        names: list[str] = []
        while args:
            arg = args.pop(0)
            if arg.startswith("-") and len(arg) > 1:
                self.read_letters(arg, args)
            else:
                names.append(arg)
        return names

    def read_letters(self, arg: str, args: list[str]) -> None:
        """Read a word of option letters: -s, and -o and -d, which take the
        rest of the word or the next one."""
        for index, letter in enumerate(arg[1:], start=2):
            if letter == "s":
                self.single = True
            elif letter in "od":
                value = arg[index:] or next_word(args)
                if letter == "d":
                    self.separator = value
                else:
                    self.omit.update(value.split(","))
                return


commands["kill"] = Command_kill
commands["/bin/kill"] = Command_kill
commands["/usr/bin/kill"] = Command_kill
commands["/bin/pgrep"] = Command_pgrep
commands["/usr/bin/pgrep"] = Command_pgrep
commands["/bin/pkill"] = Command_pkill
commands["/usr/bin/pkill"] = Command_pkill
commands["/bin/killall"] = Command_killall
commands["/usr/bin/killall"] = Command_killall
commands["/bin/pidof"] = Command_pidof
commands["/usr/bin/pidof"] = Command_pidof
commands["/sbin/pidof"] = Command_pidof
