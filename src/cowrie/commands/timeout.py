# SPDX-FileCopyrightText: 2026 MobsLInep
#
# SPDX-License-Identifier: BSD-3-Clause

"""
timeout: runs the command it is given and ends it when the time is up, as
GNU coreutils 9.1 (Debian 12) does
"""

from __future__ import annotations

import getopt
import re
from typing import TYPE_CHECKING, Any

from cowrie.commands.nohup import RunsCommand
from cowrie.shell.pipe import BASH_BUILTINS

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

TIMEOUT_HELP = """Usage: timeout [OPTION] DURATION COMMAND [ARG]...
  or:  timeout [OPTION]
Start COMMAND, and kill it if still running after DURATION.

Mandatory arguments to long options are mandatory for short options too.
      --preserve-status
                 exit with the same status as COMMAND, even when the
                   command times out
      --foreground
                 when not running timeout directly from a shell prompt,
                   allow COMMAND to read from the TTY and get TTY signals;
                   in this mode, children of COMMAND will not be timed out
  -k, --kill-after=DURATION
                 also send a KILL signal if COMMAND is still running
                   this long after the initial signal was sent
  -s, --signal=SIGNAL
                 specify the signal to be sent on timeout;
                   SIGNAL may be a name like 'HUP' or a number;
                   see 'kill -l' for a list of signals
  -v, --verbose  diagnose to stderr any signal sent upon timeout
      --help        display this help and exit
      --version     output version information and exit

DURATION is a floating point number with an optional suffix:
's' for seconds (the default), 'm' for minutes, 'h' for hours or 'd' for days.
A duration of 0 disables the associated timeout.

Upon timeout, send the TERM signal to COMMAND, if no other SIGNAL specified.
The TERM signal kills any process that does not block or catch that signal.
It may be necessary to use the KILL signal, since this signal can't be caught.

EXIT status:
  124  if COMMAND times out, and --preserve-status is not specified
  125  if the timeout command itself fails
  126  if COMMAND is found but cannot be invoked
  127  if COMMAND cannot be found
  137  if COMMAND (or timeout itself) is sent the KILL (9) signal (128+9)
  -    the exit status of COMMAND otherwise

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/timeout>
or available locally via: info '(coreutils) timeout invocation'
"""

TIMEOUT_VERSION = """timeout (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Padraig Brady.
"""

# The signals of x86 Linux in order. 0, which has the name EXIT, does nothing.
SIGNALS = (
    "EXIT HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM "
    "STKFLT CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH "
    "POLL PWR SYS"
).split()

DURATION = re.compile(
    r"(\+?(?:(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?"
    r"|(?i:inf|infinity)))([smhd]?)"
)
SUFFIX_SECONDS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}

LONG_OPTIONS = [
    "foreground",
    "help",
    "kill-after=",
    "preserve-status",
    "signal=",
    "verbose",
    "version",
]


def parse_duration(text: str) -> float | None:
    """The seconds in a duration such as "1.5m", or None if it is invalid."""
    match = DURATION.fullmatch(text)
    if match is None:
        return None
    return float(match[1]) * SUFFIX_SECONDS[match[2]]


def parse_signal(text: str) -> str | None:
    """The name of a signal given as "TERM", "sigterm", "15" or as the exit
    status 143, or None if there is no such signal."""
    if re.fullmatch("[0-9]+", text):
        number = int(text)
        if number >= 128:
            number -= 128
        return SIGNALS[number] if number < len(SIGNALS) else None
    name = text.upper().removeprefix("SIG")
    return name if name in SIGNALS else None


class Command_timeout(RunsCommand):
    """
    Like the real one, this stays the parent of the command it runs: it keeps
    its place on the cmdstack below that command, holds the timer, and exits
    when the command does. The timer is thus cancelled with this command,
    whether the command it runs is a single one or a shell running several.
    """

    # The command reads the stdin of the shell that ran timeout.
    inherits_stdin = True

    signal = "TERM"
    kill_after = 0.0
    preserve_status = False
    verbose = False
    timed_out = False
    # Set when expire() ends the command itself, so that resume() does nothing.
    ending = False
    # The shell that a "sh -c" leaves in its place when it has to wait.
    child_shell: Any = None

    def fail(self, message: str = "") -> None:
        """timeout's own failures end with 125, apart from its command's status."""
        if message:
            self.errorWrite(f"timeout: {message}\n")
        self.errorWrite("Try 'timeout --help' for more information.\n")
        self.exit(125)

    def option_error(self, err: getopt.GetoptError) -> str:
        """The message getopt_long(3) gives for a Python getopt error."""
        opt = err.opt
        if len(opt) == 1 and f"--{opt}" not in self.args:
            if "requires argument" in err.msg:
                return f"option requires an argument -- '{opt}'"
            return f"invalid option -- '{opt}'"
        if "requires argument" in err.msg:
            return f"option '--{opt}' requires an argument"
        if "must not have an argument" in err.msg:
            return f"option '--{opt}' doesn't allow an argument"
        word = next((a for a in self.args if a.startswith(f"--{opt}")), f"--{opt}")
        return f"unrecognized option '{word}'"

    def operands(self) -> list[str] | None:
        """Read the options and return the duration, the command and its
        arguments, or None when timeout ended itself."""
        try:
            optlist, operands = getopt.getopt(self.args, "k:s:v", LONG_OPTIONS)
        except getopt.GetoptError as err:
            self.fail(self.option_error(err))
            return None
        for opt, value in optlist:
            if opt in ("--help", "--version"):
                self.write(TIMEOUT_HELP if opt == "--help" else TIMEOUT_VERSION)
                self.exit()
                return None
            if opt in ("-s", "--signal"):
                signal = parse_signal(value)
                if signal is None:
                    self.fail(f"'{value}': invalid signal")
                    return None
                self.signal = signal
            elif opt in ("-k", "--kill-after"):
                # Every command here ends at the first signal, so this matters
                # only after signal 0.
                kill_after = parse_duration(value)
                if kill_after is None:
                    self.fail(f"invalid time interval '{value}'")
                    return None
                self.kill_after = kill_after
            elif opt == "--preserve-status":
                self.preserve_status = True
            elif opt in ("-v", "--verbose"):
                self.verbose = True
        if len(operands) < 2:
            self.fail()
            return None
        return operands

    def is_only_builtin(self, name: str) -> bool:
        """Whether only the shell knows this command (cd, exit): there is no
        file for timeout to run."""
        return name in BASH_BUILTINS and not any(
            self.fs.exists(self.fs.resolve_path(f"{path}/{name}", self.cwd))
            for path in self.environ.get("PATH", "").split(":")
            if path
        )

    def start(self) -> None:
        operands = self.operands()
        if operands is None:
            return
        duration, *argv = operands
        seconds = parse_duration(duration)
        if seconds is None:
            self.fail(f"invalid time interval '{duration}'")
            return
        not_found = (
            f"timeout: failed to run command '{argv[0]}': No such file or directory\n"
        )
        if self.is_only_builtin(argv[0]):
            self.errorWrite(not_found)
            self.exit(127)
            return

        # A shell run by timeout is interactive only if the one below is.
        self.interactive = getattr(self.shell, "interactive", False)
        self.run(argv, not_found, None, self.input_data)
        if self.exited:
            return
        children = self.children()
        if not children:
            # The session is over its limits: the command was not started.
            return
        if hasattr(children[0], "queue_line"):
            self.child_shell = children[0]
        if seconds > 0:
            self.callLater(seconds, self.expire, argv[0])

    def exec_command(self, pp: Any, cmdclass: Any, *args: str) -> None:
        """Run the command above this one instead of in its place."""
        self.protocol.call_command(pp, cmdclass, *args)

    def children(self) -> list[Any]:
        """Everything on the cmdstack that runs under this command."""
        stack = self.protocol.cmdstack
        return list(stack[stack.index(self) + 1 :])

    def resume(self) -> None:
        """The command has finished: exit with its status, or with 124 if it
        outlived signal 0."""
        if self.ending:
            return
        if self.timed_out and not self.preserve_status:
            self.exit(124)
        elif self.child_shell is not None:
            self.exit(self.child_shell.last_exit_code)
        else:
            self.exit(getattr(self, "last_exit_code", 0))

    def expire(self, name: str) -> None:
        """The time is up: end the command and all that it started, unless the
        signal is 0, which only -k follows up."""
        self.timed_out = True
        if self.verbose:
            self.errorWrite(
                f"timeout: sending signal {self.signal} to command '{name}'\n"
            )
        if self.signal == "EXIT":
            if self.kill_after > 0:
                self.signal = "KILL"
                self.callLater(self.kill_after, self.expire, name)
            return
        self.ending = True
        status = 128 + SIGNALS.index(self.signal)
        children = self.children()
        # The shells go first, so that none of them runs its next command
        # when the one it waits for ends.
        for child in children:
            if hasattr(child, "queue_line"):
                self.protocol.cmdstack.remove(child)
        for child in reversed(children):
            if not hasattr(child, "queue_line"):
                child.exit(status)
        if self.signal == "KILL" and self.interactive:
            # timeout sends itself the same signal, and bash reports that.
            self.shell._write_shell_error(b"Killed\n")
        if self.signal == "KILL" or self.preserve_status:
            self.exit(status)
        else:
            self.exit(124)


commands["/usr/bin/timeout"] = Command_timeout
commands["timeout"] = Command_timeout
