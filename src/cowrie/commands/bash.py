# SPDX-FileCopyrightText: 2009 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2024-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Implements bash/sh shell command for cowrie honeypot.
# ABOUTME: Handles -c flags, piped input, script file execution, and interactive shells.

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.honeypot import HoneyPotShell
from cowrie.shell.script import run_script_file

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_sh(HoneyPotCommand):
    consumes_stdin = True

    def start(self) -> None:
        if self.args and self.args[0].strip() == "-c":
            if len(self.args) == 1:
                # sh is dash, which words this in its own way.
                self.errorWrite(
                    f"{self.argv0}: 0: -c requires an argument\n"
                    if self.argv0.rsplit("/", 1)[-1] == "sh"
                    else f"{self.argv0}: -c: option requires an argument\n"
                )
                self.exit(2)
                return

            # The commands are one argument; $0, $1 and so on come after it.
            line = self.args[1]

            # it might be sh -c 'echo "sometext"', so don't use line.strip('\'\"')
            # An empty argument is valid, and runs nothing.
            if line and (
                (line[0] == "'" and line[-1] == "'")
                or (line[0] == '"' and line[-1] == '"')
            ):
                line = line[1:-1]

            self.execute_commands(line, self.args[2:])
            self.exit()

        elif self.input_data:
            # Piped stdin is attacker bytes and need not be valid UTF-8.
            self.execute_commands(self.input_data.decode("utf8", errors="replace"))
            self.exit()

        elif self.args and not self.args[0].startswith("-"):
            self.execute_script_file(self.args[0])
            self.exit()

        else:
            self.interactive_shell()

    @property
    def argv0(self) -> str:
        """The name this shell was invoked by: bash, sh, /bin/bash ..."""
        return getattr(self.pp, "argv0", None) or "bash"

    def execute_script_file(self, filename: str) -> None:
        # bash refuses to run a binary file and reports it the same way for a
        # missing one; the script contents otherwise go straight to the parser.
        path = self.fs.resolve_path(filename, self.cwd)
        run_script_file(
            self,
            path,
            name=filename,
            args=self.args[1:],
            not_found_message=f"{self.argv0}: {filename}: No such file or directory\n",
            binary_message=(
                f"{self.argv0}: {filename}: cannot execute binary file: "
                "Exec format error\n"
            ),
        )

    def execute_commands(self, cmds: str, args: list[str] | None = None) -> None:
        # self.input_data holds commands passed via PIPE
        # create new HoneyPotShell for our a new 'sh' shell
        # The sh process becomes this shell: it keeps the command's PID.
        shell = HoneyPotShell(
            self.protocol,
            interactive=False,
            pid=self.pid,
            ppid=self.ppid,
            comm=self.comm,
        )
        shell.name = args[0] if args else self.argv0
        shell.set_positional_params(args[1:] if args else [])
        self.protocol.cmdstack.append(shell)

        # call lineReceived method that indicates that we have some commands to parse
        shell.lineReceived(cmds)

        # `bash -c '...'` exits with the status of the last command it ran.
        self.exit_code = shell.last_exit_code

        # The shell removes itself from cmdstack in _finish() once its queue is
        # drained. A pop() here would remove whatever is on top instead, which
        # for a `-c` command that launched an async wget/curl is the in-flight
        # command, not this shell.

    def exec_channel_stdin(self) -> bool:
        """Whether this shell is the SSH exec command itself, with the live
        channel as its stdin: nothing on the cmdstack beneath it but the exec
        parser shell, and no pipe or buffered input feeding it."""
        # Imported here: cowrie.shell.protocol loads the command modules while
        # its module body is still executing, so a top-level import is circular.
        from cowrie.shell.protocol import HoneyPotExecProtocol

        return (
            isinstance(self.protocol, HoneyPotExecProtocol)
            and len(self.protocol.cmdstack) == 2
            and self.input_data is None
            and not getattr(self.pp, "stdin_from_pipe", False)
        )

    def interactive_shell(self) -> None:
        parentshell = self.protocol.cmdstack[-2]
        if self.exec_channel_stdin():
            # The shell was exec'd as the SSH command (`ssh host bash`): its
            # stdin is the live channel, so keep reading command lines from it
            # until EOF. A pty request makes the shell interactive, with a
            # prompt; TERM alone does not, as a client can send it without one.
            interactive = self.protocol.terminal.has_pty
            reads_stdin = True
            self.protocol.stdin_line_mode = True
        elif not getattr(parentshell, "interactive", True):
            # A sub-shell launched from a non-interactive parent (pipe,
            # redirect, or command substitution) will never have a terminal
            # feeding its stdin, so spawning an interactive shell would leak it
            # on the cmdstack and write a prompt into captured output via
            # showPrompt(). Behave like EOF instead.
            self.exit()
            return
        else:
            interactive = True
            reads_stdin = False
        shell = HoneyPotShell(
            self.protocol,
            interactive=interactive,
            reads_stdin=reads_stdin,
            pid=self.pid,
            ppid=self.ppid,
            comm=self.comm,
        )
        # A shell reading commands from stdin names itself as invoked; it has
        # no -c string to name in its syntax errors.
        shell.name = self.argv0
        shell.syntax_label = None
        # TODO: copy more variables, but only exported variables
        try:
            shell.environ["SHLVL"] = str(int(parentshell.environ["SHLVL"]) + 1)
        except KeyError:
            shell.environ["SHLVL"] = "1"
        self.protocol.cmdstack.append(shell)
        self.protocol.cmdstack.remove(self)
        shell.showPrompt()


commands["/bin/bash"] = Command_sh
commands["bash"] = Command_sh
commands["/bin/sh"] = Command_sh
commands["sh"] = Command_sh
commands["/bin/dash"] = Command_sh
commands["dash"] = Command_sh


class Command_exit(HoneyPotCommand):
    def call(self) -> None:
        # `exit [N]` exits with N, or the last command's status ($?) by default.
        shell = self.protocol.cmdstack[-2]
        self.errorWrite(shell.exit_notice())
        code = getattr(shell, "last_exit_code", 0)
        if self.args:
            try:
                code = int(self.args[0]) & 0xFF
            except ValueError:
                self.errorWrite(
                    f"{self.shell.error_prefix()}exit: {self.args[0]}: "
                    "numeric argument required\n"
                )
                code = 2
        # The code is the dying shell's final status: whoever launched the
        # shell (sh -c, su -c, a substitution) reads it from last_exit_code.
        self.exit_code = code
        shell.exit_shell(code)
        # start() follows with exit(); with the shell gone that either resumes
        # the command that launched it (nested shell) or, on an empty cmdstack
        # (top-level shell), ends the session with this exit_code.


class Command_logout(Command_exit):
    """``logout``: `exit` for a login shell; any other shell refuses it."""

    def call(self) -> None:
        if not self.shell.is_login_shell:
            self.errorWrite(
                f"{self.shell.error_prefix()}logout: not login shell: use `exit'\n"
            )
            self.exit_code = 1
            return
        super().call()


commands["exit"] = Command_exit
commands["logout"] = Command_logout
