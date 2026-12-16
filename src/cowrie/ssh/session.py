# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
This module contains ...
"""

from __future__ import annotations

from typing import Literal

from twisted.conch.ssh import session
from twisted.conch.ssh.common import getNS
from twisted.logger import Logger

# Most output a session channel holds back for a client that does not open
# its window: twice the window OpenSSH's client offers (2 MiB). A client
# that never sends SSH_MSG_CHANNEL_WINDOW_ADJUST otherwise makes the
# channel keep everything the shell writes, without limit. Stdout and stderr
# count together.
MAX_PENDING_OUTPUT = 4 << 20


class HoneyPotSSHSession(session.SSHSession):
    """
    This is an SSH channel that's used for SSH sessions
    """

    _log = Logger()
    _output_dropped: bool = False

    def __init__(self, *args, **kw):
        session.SSHSession.__init__(self, *args, **kw)

    def write(self, data: bytes) -> None:
        """
        Twisted keeps output beyond the client's window in self.buf until
        the client opens the window. Keep at most MAX_PENDING_OUTPUT of it,
        counted together with held stderr; the rest is dropped and the drop
        is logged once.
        """
        if not self.buf:
            session.SSHSession.write(self, data)
            excess = self._held() - MAX_PENDING_OUTPUT
            if excess > 0:
                self.buf = self.buf[:-excess]
                self._drop_output()
            return
        room = MAX_PENDING_OUTPUT - self._held()
        if room < len(data):
            self._drop_output()
        if room > 0:
            self.buf += data[:room]

    def writeExtended(self, dataType: int, data: bytes) -> None:
        """
        Stderr of a session without a pty goes on the extended data stream,
        which Twisted holds in self.extBuf when the window is closed. It
        shares MAX_PENDING_OUTPUT with stdout.
        """
        if not self.extBuf:
            session.SSHSession.writeExtended(self, dataType, data)
            excess = self._held() - MAX_PENDING_OUTPUT
            if excess > 0:
                # Twisted keeps each entry as a [type, data] list and appends to
                # its data in place; the stubs type it as a tuple.
                self.extBuf[-1][1] = self.extBuf[-1][1][:-excess]  # type: ignore[index]
                self._drop_output()
            return
        room = MAX_PENDING_OUTPUT - self._held()
        if room < len(data):
            self._drop_output()
        if room > 0:
            session.SSHSession.writeExtended(self, dataType, data[:room])

    def _held(self) -> int:
        """Output held back for the client, on stdout and stderr together."""
        return len(self.buf) + sum(len(held) for _, held in self.extBuf)

    def _drop_output(self) -> None:
        if not self._output_dropped:
            self._output_dropped = True
            self._log.info(
                "Client does not read its output; holding at most {limit} bytes",
                limit=MAX_PENDING_OUTPUT,
            )

    def request_env(self, data: bytes) -> Literal[0, 1]:
        name, rest = getNS(data)
        value, rest = getNS(rest)

        if rest:
            self._log.info("Extra data in request_env: {rest!r}", rest=rest)
            return 1

        # Name and value are attacker input from the env request and need
        # not be valid UTF-8.
        name_str = name.decode("utf-8", errors="replace")
        value_str = value.decode("utf-8", errors="replace")
        self.conn.transport.events.dispatch(  # type: ignore[union-attr]
            "cowrie.client.var",
            "request_env: %(name)s=%(value)s",
            name=name_str,
            value=value_str,
        )
        # FIXME: This only works for shell, not for exec command
        if self.session:
            self.session.environ[name_str] = value_str  # type: ignore[attr-defined]
        return 0

    def request_agent(self, data: bytes) -> int:
        self._log.info("request_agent: {data!r}", data=data)
        return 0

    def request_x11_req(self, data: bytes) -> int:
        self._log.info("request_x11: {data!r}", data=data)
        return 0

    def closed(self) -> None:
        """
        This is reliably called on session close/disconnect and calls the avatar
        """
        session.SSHSession.closed(self)
        self.client = None

    def eofReceived(self) -> None:
        """
        Redirect EOF to emulated shell. If shell is gone, then disconnect
        """
        if self.session:
            self.session.eofReceived()
        else:
            self.loseConnection()

    def sendEOF(self) -> None:
        """
        Utility function to request to send EOF for this session
        """
        assert self.conn is not None
        self.conn.sendEOF(self)

    def sendClose(self) -> None:
        """
        Utility function to request to send close for this session
        """
        assert self.conn is not None
        self.conn.sendClose(self)

    def channelClosed(self) -> None:
        self._log.info("Called channelClosed in SSHSession")
