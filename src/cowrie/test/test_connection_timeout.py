# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests that the timeout of an SSH or Telnet connection counts idle
# ABOUTME: time after the login, and stays a fixed limit before it.

from __future__ import annotations

import unittest
from unittest.mock import MagicMock, patch

from twisted.conch.ssh.connection import (
    MSG_CHANNEL_DATA,
    MSG_CHANNEL_OPEN,
    MSG_CHANNEL_WINDOW_ADJUST,
    MSG_GLOBAL_REQUEST,
)
from twisted.conch.ssh.transport import MSG_IGNORE
from twisted.conch.telnet import IAC, NAWS, NOP, SB, SE, WILL
from twisted.internet.task import Clock

from cowrie.ssh import transport as ssh_transport
from cowrie.telnet import transport as telnet_transport
from cowrie.telnet.userauth import HoneyPotTelnetAuthProtocol


class SSHInteractiveTimeoutTests(unittest.TestCase):
    """The limit set at the login ends an idle connection, not a busy one."""

    def setUp(self) -> None:
        self.clock = Clock()
        self.t = ssh_transport.HoneyPotSSHTransport()
        self.t.callLater = self.clock.callLater  # type: ignore[assignment,method-assign]
        self.t.transport = MagicMock()
        self.t.auth_timeout = 120
        self.t.interactive_timeout = 300
        self.t.outgoingCompressionType = b"none"
        self.t.incomingCompressionType = b"none"
        self.t.setTimeout(self.t.auth_timeout)
        self.addCleanup(self.t.setTimeout, None)

    def _log_in(self) -> None:
        service = MagicMock()
        service.name = b"ssh-connection"
        with patch("twisted.conch.ssh.transport.SSHServerTransport.setService"):
            self.t.setService(service)

    def _receive(self, message: int) -> None:
        with patch("twisted.conch.ssh.transport.SSHServerTransport.dispatchMessage"):
            self.t.dispatchMessage(message, b"")

    def _closed(self) -> bool:
        return bool(self.t.transport.loseConnection.called)

    def test_idle_connection_ends_after_the_timeout(self) -> None:
        self._log_in()
        self.clock.advance(299)
        self.assertFalse(self._closed())
        self.clock.advance(1)
        self.assertTrue(self._closed())

    def test_channel_traffic_starts_the_timeout_anew(self) -> None:
        self._log_in()
        for message in (MSG_CHANNEL_OPEN, MSG_CHANNEL_DATA, MSG_CHANNEL_WINDOW_ADJUST):
            self.clock.advance(250)
            self._receive(message)
        # 750 seconds after the login, 0 after the last message.
        self.assertFalse(self._closed())
        self.clock.advance(299)
        self.assertFalse(self._closed())
        self.clock.advance(1)
        self.assertTrue(self._closed())

    def test_keepalive_does_not_start_it_anew(self) -> None:
        self._log_in()
        for message in (MSG_GLOBAL_REQUEST, MSG_IGNORE):
            self.clock.advance(140)
            self._receive(message)
        self.clock.advance(20)
        self.assertTrue(self._closed())

    def test_before_the_login_the_limit_is_fixed(self) -> None:
        self.clock.advance(100)
        self._receive(MSG_CHANNEL_DATA)
        self.clock.advance(20)
        self.assertTrue(self._closed())

    def test_message_after_the_timeout_starts_no_timer(self) -> None:
        self._log_in()
        self.clock.advance(300)
        self.assertTrue(self._closed())
        self._receive(MSG_CHANNEL_DATA)
        self.assertEqual(self.clock.getDelayedCalls(), [])

    def test_losing_the_connection_cancels_the_timer(self) -> None:
        self._log_in()
        self._receive(MSG_CHANNEL_DATA)
        self.t.connectionLost()
        self.assertEqual(self.clock.getDelayedCalls(), [])


class TelnetIdleTimeoutTests(unittest.TestCase):
    """The limit set at the login ends an idle connection, not a busy one."""

    def setUp(self) -> None:
        self.clock = Clock()
        self.t = telnet_transport.CowrieTelnetTransport()
        self.t.callLater = self.clock.callLater  # type: ignore[assignment,method-assign]
        self.t.transport = MagicMock()
        self.t.factory = None
        self.t.connectionMade()
        self.addCleanup(self.t.setTimeout, None)

    def _receive(self, data: bytes) -> None:
        with patch("cowrie.telnet.transport.TelnetTransport.applicationDataReceived"):
            self.t.applicationDataReceived(data)

    def _closed(self) -> bool:
        return bool(self.t.transport.loseConnection.called)

    def test_input_after_the_login_starts_the_timeout_anew(self) -> None:
        self.t.protocol = MagicMock()
        self.t.setTimeout(180)
        for _ in range(3):
            self.clock.advance(150)
            self._receive(b"uname -a\n")
        self.assertFalse(self._closed())
        self.clock.advance(179)
        self.assertFalse(self._closed())
        self.clock.advance(1)
        self.assertTrue(self._closed())

    def test_idle_connection_ends_after_the_timeout(self) -> None:
        self.t.protocol = MagicMock()
        self.t.setTimeout(180)
        self.clock.advance(180)
        self.assertTrue(self._closed())

    def test_before_the_login_the_limit_is_fixed(self) -> None:
        self.t.protocol = MagicMock(spec=HoneyPotTelnetAuthProtocol)
        self.t.setTimeout(120)
        self.clock.advance(100)
        self._receive(b"root\n")
        self.clock.advance(20)
        self.assertTrue(self._closed())

    def test_option_negotiation_does_not_start_it_anew(self) -> None:
        self.t.protocol = MagicMock()
        self.t.setTimeout(180)
        self.clock.advance(100)
        self.t.dataReceived(IAC + WILL + NAWS)
        self.t.dataReceived(IAC + SB + NAWS + b"\x00\x50\x00\x18" + IAC + SE)
        self.t.dataReceived(IAC + NOP)
        self.clock.advance(80)
        self.assertTrue(self._closed())

    def test_losing_the_connection_cancels_the_timer(self) -> None:
        self.t.protocol = MagicMock()
        self.t.setTimeout(180)
        self._receive(b"uname -a\n")
        self.t.connectionLost()
        self.assertEqual(self.clock.getDelayedCalls(), [])


if __name__ == "__main__":
    unittest.main()
