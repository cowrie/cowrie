# SPDX-FileCopyrightText: 2026 sudu787
#
# SPDX-License-Identifier: BSD-3-Clause
"""Tests for proxy backend username mapping."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from twisted.conch.ssh.common import getNS

from cowrie.core.auth import UserDB, proxy_backend_username
from cowrie.core.config import CowrieConfig
from cowrie.ssh_proxy.client_transport import BackendSSHFactory, BackendSSHTransport
from cowrie.telnet_proxy.handler import TelnetHandler


class ProxyUsernameMappingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        Path(self.tmp.name, "userdb.txt").write_text(
            "admin:operator:secret\n"
            "root:x:*\n"
            "/^guest/:guestuser:*\n"
            "bad:invalid user:*\n"
            "*:x:other\n",
            encoding="ascii",
        )
        for section, option, value in (
            ("honeypot", "etc_path", self.tmp.name),
            ("proxy", "backend_user", "fallback"),
            ("proxy", "backend_pass", "backend"),
            ("proxy", "use_userdb_backend_user", "true"),
        ):
            old = CowrieConfig.get(section, option, raw=True, fallback=None)
            self.addCleanup(self.restore_option, section, option, old)
            CowrieConfig.set(section, option, value)

    @staticmethod
    def restore_option(section: str, option: str, old: str | None) -> None:
        if old is None:
            CowrieConfig.remove_option(section, option)
        else:
            CowrieConfig.set(section, option, old)

    def test_mapping_and_fallbacks(self) -> None:
        self.assertEqual(proxy_backend_username(b"admin"), b"operator")
        self.assertEqual(proxy_backend_username(b"guest123"), b"guestuser")
        for username in (b"root", b"bad", b"unknown", None):
            with self.subTest(username=username):
                self.assertEqual(proxy_backend_username(username), b"fallback")

    def test_opt_in_and_frontend_authentication(self) -> None:
        self.assertTrue(UserDB().checklogin(b"admin", b"secret"))
        self.assertFalse(UserDB().checklogin(b"admin", b"wrong"))
        CowrieConfig.set("proxy", "use_userdb_backend_user", "false")
        self.assertEqual(proxy_backend_username(b"admin"), b"fallback")

    def test_ssh_remembers_username_before_secure_connection(self) -> None:
        factory = BackendSSHFactory()
        factory.server = SimpleNamespace(frontendAuthenticated=True, to_backend=Mock())
        transport = BackendSSHTransport(factory)
        transport.canAuth = False
        transport.authSent = False
        transport.frontendTriedUsername = None
        with patch.object(transport, "sendPacket") as send_packet:
            transport.authenticateBackend(b"admin", b"secret")
            send_packet.assert_not_called()
            transport.canAuth = True
            transport.authenticateBackend()
            payload = send_packet.call_args.args[1]
        self.assertEqual(getNS(payload)[0], b"operator")
        queue = transport.factory.server.to_backend
        queue.release.assert_not_called()
        transport.dispatchMessage(52, b"")
        queue.release.assert_called_once()

    def test_telnet_uses_mapped_username(self) -> None:
        handler = TelnetHandler.__new__(TelnetHandler)
        handler.currentData = b"admin\r\n"
        handler.usernameState = b""
        with patch.object(handler, "sendFrontend"):
            handler.processUsernameInput()
        self.assertEqual(handler.currentData, b"operator\r\n")

    def test_telnet_negotiation_uses_mapped_username(self) -> None:
        handler = TelnetHandler.__new__(TelnetHandler)
        handler.currentData = b"prefix:admin:suffix"
        handler.usernameInNegotiationRegex = rb"(prefix:)(.*)(:suffix)"
        handler.server = SimpleNamespace(events=None)
        handler.setProcessingStateFrontend()
        self.assertEqual(handler.currentData, b"prefix:operator:suffix")
        self.assertEqual(handler.usernameState, b"admin")

    def test_deny_rules_do_not_shadow_backend_mapping(self) -> None:
        Path(self.tmp.name, "userdb.txt").write_text(
            "*:x:!123456\nroot:x:!root\nroot:myroot:*\nadmin:operator:secret\n",
            encoding="ascii",
        )
        self.assertFalse(UserDB().checklogin(b"root", b"root"))
        self.assertTrue(UserDB().checklogin(b"root", b"goodpass"))
        self.assertEqual(proxy_backend_username(b"root"), b"myroot")
        self.assertEqual(proxy_backend_username(b"admin"), b"operator")

    def test_ssh_uses_mapped_username_when_frontend_auths_before_backend_connects(
        self,
    ) -> None:
        from cowrie.ssh_proxy.userauth import ProxySSHAuthServer

        frontend = SimpleNamespace(
            sendPacket=Mock(),
            frontendAuthenticated=False,
            frontendTriedUsername=None,
            frontendTriedPassword=None,
            to_frontend=Mock(),
            to_backend=Mock(),
            sshParse=SimpleNamespace(client=None),
        )
        auth = ProxySSHAuthServer()
        auth.transport = frontend
        auth.user = b"admin"
        auth.triedPassword = b"secret"
        auth._cbFinishedAuth(None)

        factory = BackendSSHFactory()
        factory.server = frontend
        backend = BackendSSHTransport(factory)
        backend.canAuth = True
        with patch.object(backend, "sendPacket") as send_packet:
            backend.authenticateBackend()
            payload = send_packet.call_args.args[1]
        self.assertEqual(getNS(payload)[0], b"operator")
