# SPDX-FileCopyrightText: 2014 Peter Reuterås <peter@reuteras.com>
# SPDX-FileCopyrightText: 2015-2024 Michel Oosterhof <michel@oosterhof.net>
# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

"""
nohup and setsid: each runs the command it is given, as GNU coreutils 9.1
and util-linux 2.38.1 (Debian 12) do
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import FD_STDIN, FD_TERMINAL, PipeProtocol

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

NOHUP_HELP = """Usage: nohup COMMAND [ARG]...
  or:  nohup OPTION
Run COMMAND, ignoring hangup signals.

      --help        display this help and exit
      --version     output version information and exit

If standard input is a terminal, redirect it from an unreadable file.
If standard output is a terminal, append output to 'nohup.out' if possible,
'$HOME/nohup.out' otherwise.
If standard error is a terminal, redirect it to standard output.
To save output to FILE, use 'nohup COMMAND > FILE'.

NOTE: your shell may have its own version of nohup, which usually supersedes
the version described here.  Please refer to your shell's documentation
for details about the options it supports.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/nohup>
or available locally via: info '(coreutils) nohup invocation'
"""

NOHUP_VERSION = """nohup (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Jim Meyering.
"""

SETSID_HELP = """
Usage:
 setsid [options] <program> [arguments ...]

Run a program in a new session.

Options:
 -c, --ctty     set the controlling terminal to the current one
 -f, --fork     always fork
 -w, --wait     wait program to exit, and use the same return
 -h, --help     display this help
 -V, --version  display version

For more details see setsid(1).
"""

SETSID_FLAGS = {"c": "ctty", "f": "fork", "w": "wait", "h": "help", "V": "version"}


class RunsCommand(HoneyPotCommand):
    """A command that execs the command named in its arguments."""

    consumes_stdin = True

    def run(
        self,
        argv: list[str],
        not_found: str,
        redirections: list[dict[str, Any]] | None = None,
        stdin: bytes | None = None,
    ) -> None:
        """Start ``argv`` in this command's place, with its stdin, stdout and
        redirections; ``redirections`` are applied on top. A name that is no
        command ends with ``not_found`` and status 127."""
        cmdclass = self.find_command(argv)
        if not cmdclass:
            self.errorWrite(not_found)
            self.exit(127)
            return
        if not self.exec_program(
            cmdclass,
            argv[1:],
            argv0=argv[0],
            stdin=stdin,
            redirections=redirections,
        ):
            self.exit(125)


class Command_nohup(RunsCommand):
    def fail(self, message: str) -> None:
        """nohup's own failures end with 125, apart from its command's status."""
        self.errorWrite(f"nohup: {message}\n")
        self.errorWrite("Try 'nohup --help' for more information.\n")
        self.exit(125)

    def operands(self) -> list[str] | None:
        """The command and its arguments, or None when nohup ended itself:
        with --help, --version or an error about its options."""
        argv = self.args
        if argv and argv[0] in ("--help", "--version"):
            self.write(NOHUP_HELP if argv[0] == "--help" else NOHUP_VERSION)
            self.exit()
            return None
        if argv and argv[0] == "--":
            argv = argv[1:]
        elif argv and argv[0].startswith("--"):
            self.fail(f"unrecognized option '{argv[0]}'")
            return None
        elif argv and argv[0].startswith("-") and len(argv[0]) > 1:
            self.fail(f"invalid option -- '{argv[0][1]}'")
            return None
        if not argv:
            self.fail("missing operand")
            return None
        return argv

    def detach(self) -> tuple[list[dict[str, Any]], bool]:
        """Take each of the three streams away from the terminal, and leave
        a stream alone that is a pipe or a file already, as nohup does.
        Returns the redirections and whether stdin is ignored."""
        targets = self.pp.targets
        on_terminal = getattr(self.protocol.terminal, "has_pty", True)
        ignoring_input = (
            on_terminal
            and not self.pp.stdin_from_pipe
            and targets.get(0, (None,))[0] == FD_STDIN
        )
        to_file = on_terminal and targets.get(1, (None,))[0] == FD_TERMINAL
        stderr_too = on_terminal and targets.get(2, (None,))[0] == FD_TERMINAL

        redirections: list[dict[str, Any]] = []
        prefix = "ignoring input and " if ignoring_input else ""
        if to_file:
            self.errorWrite(f"nohup: {prefix}appending output to 'nohup.out'\n")
            path = self.fs.resolve_path("nohup.out", self.cwd)
            if not self.fs.exists(path):
                self.fs.mkfile(path, self.user["uid"], self.user["gid"], 0, 0o100600)
            redirections.append(
                {"type": "file", "fd": 1, "target": "nohup.out", "append": True}
            )
        elif stderr_too:
            self.errorWrite(f"nohup: {prefix}redirecting stderr to stdout\n")
        elif ignoring_input:
            self.errorWrite("nohup: ignoring input\n")
        if stderr_too:
            redirections.append({"type": "dup", "fd": 2, "target": 1})
        return redirections, ignoring_input

    def start(self) -> None:
        argv = self.operands()
        if argv is None:
            return
        redirections, ignoring_input = self.detach()
        self.run(
            argv,
            f"nohup: failed to run command '{argv[0]}': No such file or directory\n",
            redirections,
            None if ignoring_input else self.input_data,
        )


class Command_setsid(RunsCommand):
    def fail(self, message: str) -> None:
        self.errorWrite(f"setsid: {message}\n")
        self.errorWrite("Try 'setsid --help' for more information.\n")
        self.exit(1)

    @staticmethod
    def flags_of(word: str) -> list[str] | str:
        """The flags one option word sets, or the error it gives."""
        if word.startswith("--"):
            if word[2:] in SETSID_FLAGS.values():
                return [word[2:]]
            return f"unrecognized option '{word}'"
        for letter in word[1:]:
            if letter not in SETSID_FLAGS:
                return f"invalid option -- '{letter}'"
        return [SETSID_FLAGS[letter] for letter in word[1:]]

    def options(self) -> tuple[set[str], list[str]] | None:
        """The options and the command after them, or None after an error.
        Options end at the first word that is none."""
        argv = self.args
        flags: set[str] = set()
        while argv and argv[0].startswith("-") and len(argv[0]) > 1:
            word, argv = argv[0], argv[1:]
            if word == "--":
                break
            found = self.flags_of(word)
            if isinstance(found, str):
                self.fail(found)
                return None
            flags.update(found)
        return flags, argv

    def start(self) -> None:
        parsed = self.options()
        if parsed is None:
            return
        flags, argv = parsed
        if "help" in flags or "version" in flags:
            self.write(
                SETSID_HELP if "help" in flags else "setsid from util-linux 2.38.1\n"
            )
            self.exit()
            return
        if not argv:
            self.fail("no command specified")
            return
        if "ctty" in flags and not getattr(self.protocol.terminal, "has_pty", True):
            self.errorWrite(
                "setsid: failed to set the controlling terminal: "
                "Inappropriate ioctl for device\n"
            )
            self.exit(1)
            return
        # setsid forks when it leads a process group, as a command does that
        # was started at a prompt, or with -f, and then waits only with -w.
        if "wait" not in flags and (self.shell.interactive or "fork" in flags):
            self.fork(argv)
        else:
            self.run_program(argv)

    def run_program(self, argv: list[str]) -> None:
        self.run(
            argv,
            f"setsid: failed to execute {argv[0]}: No such file or directory\n",
            None,
            self.input_data,
        )

    def fork(self, argv: list[str]) -> None:
        """Leave the command to a child in the background and end at once."""

        def child(protocol: Any) -> None:
            pp = PipeProtocol(
                protocol,
                SetsidChild,
                argv,
                self.input_data,
                self.pp.targets,
                cwd=self.cwd,
                user=self.user,
            )
            protocol.call_command(pp, SetsidChild, *argv)

        if self.shell.run_detached(child):
            self.exit(0)
            return
        self.errorWrite("setsid: fork: Resource temporarily unavailable\n")
        self.exit(1)


class SetsidChild(Command_setsid):
    """The child of a setsid that has forked: it runs the command."""

    def start(self) -> None:
        self.run_program(self.args)


commands["/usr/bin/nohup"] = Command_nohup
commands["nohup"] = Command_nohup
commands["/usr/bin/setsid"] = Command_setsid
commands["setsid"] = Command_setsid
