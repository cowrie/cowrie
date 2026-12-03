# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pwd import Passwd

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

UNCHANGED = (
    "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
)


class Command_passwd(HoneyPotCommand):
    """
    passwd as root calls it on Debian 12 (shadow 4.13, pam_unix): the new
    password is read as two lines from stdin, whether that is a terminal, a
    pipe or the SSH exec channel, and the prompts and messages go to stderr.
    """

    consumes_stdin = True
    # An exec channel in line mode delivers EOF only when something on the
    # cmdstack reads its stdin.
    reads_stdin = True

    # pam_unix asks again this often when no password is supplied.
    ATTEMPTS = 3

    def start(self) -> None:
        self.passwd: str | None = None
        self.attempt = 1
        self.line_mode: bool | None = None

        login = next((arg for arg in self.args if not arg.startswith("-")), None)
        if login is not None:
            try:
                Passwd().getpwnam(login)
            except KeyError:
                self.errorWrite(f"passwd: user '{login}' does not exist\n")
                self.exit(1)
                return

        self.errorWrite("New password: ")
        if self.input_data is not None:
            # stdin is a pipe: every line is already there.
            for line in self.input_data.decode("utf8", errors="replace").splitlines():
                self.lineReceived(line)
                if self.exited:
                    return
            self.eofReceived()
            return

        self.protocol.password_input = True
        if hasattr(self.protocol, "stdin_line_mode"):
            # The exec command itself (`ssh host passwd`): the channel is
            # stdin, so its bytes have to arrive as lines instead of being
            # buffered until the channel closes.
            self.line_mode = self.protocol.stdin_line_mode
            self.protocol.stdin_line_mode = True

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.success",
            "INPUT (%(realm)s): %(input)s",
            realm="passwd",
            input=line,
        )
        if self.passwd is None:
            self.passwd = line
            self.errorWrite("Retype new password: ")
        elif line != self.passwd:
            self.errorWrite("Sorry, passwords do not match.\n" + UNCHANGED)
            self.exit(10)
        elif line:
            self.errorWrite("passwd: password updated successfully\n")
            self.exit(0)
        else:
            self.errorWrite("No password has been supplied.\n")
            if self.attempt == self.ATTEMPTS:
                self.errorWrite(UNCHANGED)
                self.exit(10)
                return
            self.attempt += 1
            self.passwd = None
            self.errorWrite("New password: ")

    def eofReceived(self) -> None:
        self.errorWrite("Password change has been aborted.\n" + UNCHANGED)
        self.exit(10)

    def exit(self, code: int | None = None) -> None:
        self.protocol.password_input = False
        if self.line_mode is not None:
            self.protocol.stdin_line_mode = self.line_mode
            self.line_mode = None
        super().exit(code)


commands["/usr/bin/passwd"] = Command_passwd
commands["passwd"] = Command_passwd
