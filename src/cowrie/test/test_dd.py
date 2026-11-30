# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the dd command: stdin input, bs/count limiting, and
# ABOUTME: operand validation.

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


class ShellDdCommandTests(unittest.TestCase):
    """Tests for cowrie/commands/dd.py."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def test_dd_copies_piped_stdin(self) -> None:
        self.proto.lineReceived(b"printf 'abcdef' | dd 2>/dev/null")
        self.assertEqual(self.tr.value(), b"abcdef" + PROMPT)

    def test_dd_limits_piped_stdin_with_bs_and_count(self) -> None:
        self.proto.lineReceived(b"printf 'abcdef' | dd bs=2 count=2 2>/dev/null")
        self.assertEqual(self.tr.value(), b"abcd" + PROMPT)

    def test_dd_empty_stdin_exits(self) -> None:
        self.proto.lineReceived(b"printf '' | dd 2>/dev/null; echo $?")
        self.assertEqual(self.tr.value(), b"0\n" + PROMPT)

    def test_dd_invalid_operands_exit_nonzero(self) -> None:
        for cmd in (
            b"dd bogus",
            b"dd foo=bar",
            b"dd bs=0",
            b"dd count=abc",
            b"dd count=-1",
        ):
            with self.subTest(cmd=cmd):
                self.tr.clear()
                self.proto.lineReceived(cmd + b" 2>/dev/null; echo $?")
                self.assertEqual(self.tr.value(), b"1\n" + PROMPT)
