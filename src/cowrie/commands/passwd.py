# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from weakref import WeakKeyDictionary

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pwd import Passwd

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

UNCHANGED = (
    "passwd: Authentication token manipulation error\npasswd: password unchanged\n"
)
NEW_PASSWORD = "New password: "

# The passwords set in a login session, by account. The honeypot does not
# keep the password a session logged in with, so this is all passwd knows
# when a user is asked for the current one. The key is the login, which
# every channel of an SSH connection shares, not the channel.
_changed: WeakKeyDictionary[Any, dict[str, str]] = WeakKeyDictionary()


def _login(user: Any) -> Any:
    return getattr(user, "avatar", user)


class Command_passwd(HoneyPotCommand):
    """
    passwd as on Debian 12 (shadow 4.13, pam_unix): the new password is read
    as two lines from stdin, whether that is a terminal, a pipe or the SSH
    exec channel, and the prompts and messages go to stderr.

    Root sets any password for any account. Every other user changes only
    their own: they are told whose password it is on stdout, give the
    current one first, and the new one has to differ from it and be at
    least MIN_LENGTH characters long. A current password counts as right
    unless this session has set another one for the account.
    """

    consumes_stdin = True
    # An exec channel in line mode delivers EOF only when something on the
    # cmdstack reads its stdin.
    reads_stdin = True

    # pam_unix asks again this often for a new password it does not take.
    ATTEMPTS = 3
    # The shortest password pam_unix takes from a user who is not root.
    MIN_LENGTH = 6

    def start(self) -> None:
        self.passwd: str | None = None
        self.current: str | None = None
        self.attempt = 1
        self.line_mode: bool | None = None

        user = self.protocol.user
        self.is_root: bool = user.uid == 0
        self.login: str = user.username
        login = next((arg for arg in self.args if not arg.startswith("-")), None)
        if login is not None and login != self.login:
            try:
                Passwd().getpwnam(login)
            except KeyError:
                self.errorWrite(f"passwd: user '{login}' does not exist\n")
                self.exit(1)
                return
            if not self.is_root:
                self.errorWrite(
                    "passwd: You may not view or modify password information"
                    f" for {login}.\n"
                )
                self.exit(1)
                return
            self.login = login

        self.asks_current = not self.is_root
        if self.asks_current:
            self.write(f"Changing password for {self.login}.\n")
            self.errorWrite("Current password: ")
        else:
            self.errorWrite(NEW_PASSWORD)
        if self.input_data is not None:
            self.read_pipe(self.input_data)
            return

        self.protocol.password_input = True
        if hasattr(self.protocol, "stdin_line_mode"):
            # The exec command itself (`ssh host passwd`): the channel is
            # stdin, so its bytes have to arrive as lines instead of being
            # buffered until the channel closes.
            self.line_mode = self.protocol.stdin_line_mode
            self.protocol.stdin_line_mode = True

    def read_pipe(self, data: bytes) -> None:
        """stdin is a pipe: every line is already there. Answer the prompts
        with them, then end at its EOF unless passwd has exited before."""
        for line in data.decode("utf8", errors="replace").splitlines():
            self.lineReceived(line)
            if self.exited:
                return
        self.eofReceived()

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.success",
            "INPUT (%(realm)s): %(input)s",
            realm="passwd",
            input=line,
        )
        if self.asks_current:
            known = _changed.get(_login(self.protocol.user), {}).get(self.login)
            if not line or (known is not None and line != known):
                self.errorWrite(UNCHANGED)
                self.exit(10)
                return
            self.asks_current = False
            self.current = line
            self.errorWrite(NEW_PASSWORD)
        elif self.passwd is None:
            self.passwd = line
            self.errorWrite("Retype new password: ")
        elif line != self.passwd:
            self.errorWrite("Sorry, passwords do not match.\n" + UNCHANGED)
            self.exit(10)
        elif not line:
            self.refuse("No password has been supplied.")
        elif self.is_root:
            self.update(line)
        elif line == self.current:
            self.refuse("The password has not been changed.")
        elif len(line) < self.MIN_LENGTH:
            self.refuse("You must choose a longer password.")
        else:
            self.update(line)

    def update(self, password: str) -> None:
        _changed.setdefault(_login(self.protocol.user), {})[self.login] = password
        self.errorWrite("passwd: password updated successfully\n")
        self.exit(0)

    def refuse(self, reason: str) -> None:
        """Say why the new password is not taken and ask for another one,
        or give up after the last attempt."""
        self.errorWrite(f"{reason}\n")
        if self.attempt == self.ATTEMPTS:
            self.errorWrite(UNCHANGED)
            self.exit(10)
            return
        self.attempt += 1
        self.passwd = None
        self.errorWrite(NEW_PASSWORD)

    def eofReceived(self) -> None:
        if not self.asks_current:
            self.errorWrite("Password change has been aborted.\n")
        self.errorWrite(UNCHANGED)
        self.exit(10)

    def exit(self, code: int | None = None) -> None:
        self.protocol.password_input = False
        if self.line_mode is not None:
            self.protocol.stdin_line_mode = self.line_mode
            self.line_mode = None
        super().exit(code)


commands["/usr/bin/passwd"] = Command_passwd
commands["passwd"] = Command_passwd
