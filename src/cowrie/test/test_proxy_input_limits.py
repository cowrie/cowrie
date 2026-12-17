# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The proxies hold what the client types until it sends Enter; how
# ABOUTME: much they keep of it is bounded, before and after the login.

from __future__ import annotations

import os
import tempfile
import unittest
from typing import Any
from unittest import mock
from unittest.mock import MagicMock, patch

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

from cowrie.ssh_proxy.protocols.term import Term
from cowrie.telnet_proxy import handler as telnet_handler
from cowrie.telnet_proxy.handler import LoginPhase

# The default [shell] max_input_size, and a login name or password far longer
# than any real one.
COMMAND_LIMIT = 16384
LOGIN_LIMIT = 1024
LONG = b"a" * 65536


class SSHProxyCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        patcher = mock.patch.dict(os.environ, {"COWRIE_HONEYPOT_TTYLOG": "false"})
        patcher.start()
        self.addCleanup(patcher.stop)
        self.ssh = MagicMock()
        self.ssh.server.transportId = "t1"
        self.term = Term("uuid", b"session", self.ssh, 1)

    def _commands(self) -> list[str]:
        return [
            c.kwargs["input"] for c in self.ssh.server.events.dispatch.call_args_list
        ]

    def test_typed_line_is_logged(self) -> None:
        """Left arrow and backspace edit the line as on the terminal."""
        self.term.parse_packet("[SERVER]", b"lsx\x7f -l\x1b[D\x1b[D\x1b[Dz\r")
        self.assertEqual(self._commands(), ["lsz -l"])

    def test_long_line_is_logged_up_to_the_limit(self) -> None:
        self.term.parse_packet("[SERVER]", LONG)
        self.term.parse_packet("[SERVER]", b"\r")
        self.assertEqual(self._commands(), ["a" * COMMAND_LIMIT])


def _telnet_handler() -> Any:
    h = telnet_handler.TelnetHandler.__new__(telnet_handler.TelnetHandler)
    h.currentData = b""
    h.sendData = True
    h.server = MagicMock()
    h.client = MagicMock()
    h.backendLogin = b"root"
    h.backendPassword = b"secret"
    h.usernameState = b""
    h.passwordState = b""
    h.currentCommand = b""
    h.prePasswordData = False
    h.spoofAuthenticationData = False
    h.ttylogEnabled = False
    h._log = MagicMock()
    return h


class TelnetProxyInputTests(unittest.TestCase):
    """Before the login the proxy collects the username and password the
    client types, to answer the backend's prompts with its own."""

    def test_username_is_kept_up_to_the_limit(self) -> None:
        h = _telnet_handler()
        h.phase = LoginPhase.USERNAME
        with patch.object(telnet_handler.TelnetHandler, "sendFrontend"):
            for _ in range(4):
                h.currentData = LONG
                h.processUsernameInput()
        self.assertEqual(len(h.usernameState), LOGIN_LIMIT)

    def test_password_is_kept_up_to_the_limit(self) -> None:
        h = _telnet_handler()
        h.phase = LoginPhase.PASSWORD
        for _ in range(4):
            h.currentData = LONG
            h.processPasswordInput()
        self.assertEqual(len(h.passwordState), LOGIN_LIMIT)

    def test_short_username_is_kept_whole(self) -> None:
        h = _telnet_handler()
        h.phase = LoginPhase.USERNAME
        h.currentData = b"admin"
        with patch.object(telnet_handler.TelnetHandler, "sendFrontend"):
            h.processUsernameInput()
        self.assertEqual(h.usernameState, b"admin")

    def test_command_is_kept_up_to_the_limit(self) -> None:
        h = _telnet_handler()
        h.phase = LoginPhase.LOGGED_IN
        with patch.object(telnet_handler.TelnetHandler, "sendBackend"):
            for _ in range(4):
                h.addPacket("frontend", LONG)
        self.assertEqual(len(h.currentCommand), COMMAND_LIMIT)

    def test_backspaces_are_applied(self) -> None:
        self.assertEqual(
            telnet_handler.process_backspaces(b"roox\x7ft\x7f\x7f\x7fadmin"),
            b"radmin",
        )


if __name__ == "__main__":
    unittest.main()
