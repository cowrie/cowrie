# SPDX-FileCopyrightText: 2026 Dhyey Patel
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellEnvCommandTests(unittest.TestCase):
    """Tests for cowrie/commands/env.py."""

    proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
    tr = FakeTransport("", "31337")

    @classmethod
    def setUpClass(cls) -> None:
        cls.proto.makeConnection(cls.tr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proto.connectionLost()

    def setUp(self) -> None:
        self.tr.clear()

    def test_env_ignore_environment_with_assignment(self) -> None:
        self.proto.lineReceived(b"env -i FOO=bar\n")
        self.assertEqual(self.tr.value(), b"FOO=bar\n" + PROMPT)

    def test_env_ignore_environment_empty(self) -> None:
        self.proto.lineReceived(b"env -i\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_env_mere_dash_implies_ignore_environment(self) -> None:
        self.proto.lineReceived(b"env - FOO=bar\n")
        self.assertEqual(self.tr.value(), b"FOO=bar\n" + PROMPT)

    def test_env_assignment_added_to_environment(self) -> None:
        self.proto.lineReceived(b"env FOO=bar\n")
        self.assertIn(b"FOO=bar\n", self.tr.value())
        self.assertIn(b"HOME=", self.tr.value())

    def test_env_unset_removes_variable(self) -> None:
        self.proto.lineReceived(b"env -u HOME\n")
        self.assertNotIn(b"HOME=", self.tr.value())
        self.assertIn(b"PATH=", self.tr.value())

    def test_env_invalid_option_exits_125(self) -> None:
        self.proto.lineReceived(b"env -z; echo $?\n")
        self.assertIn(b"env: invalid option -- 'z'\n", self.tr.value())
        self.assertIn(b"\n125\n", self.tr.value())

    def test_env_runs_command(self) -> None:
        self.proto.lineReceived(b"env echo hello\n")
        self.assertEqual(self.tr.value(), b"hello\n" + PROMPT)

    def test_env_command_sees_assignments(self) -> None:
        self.proto.lineReceived(b"env -i FOO=bar env\n")
        self.assertEqual(self.tr.value(), b"FOO=bar\n" + PROMPT)

    def test_env_missing_command_exits_127(self) -> None:
        self.proto.lineReceived(b"env nosuchcmd123; echo $?\n")
        self.assertIn(
            b"env: 'nosuchcmd123': No such file or directory\n", self.tr.value()
        )
        self.assertIn(b"\n127\n", self.tr.value())

    def test_env_does_not_leak_assignments_to_shell(self) -> None:
        self.proto.lineReceived(b"env FOO=bar true\n")
        self.tr.clear()
        self.proto.lineReceived(b"echo $FOO\n")
        self.assertEqual(self.tr.value(), b"\n" + PROMPT)
