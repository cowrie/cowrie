# SPDX-FileCopyrightText: 2020 Peter Sufliarsky
# SPDX-FileCopyrightText: 2018-2024 Michel Oosterhof <michel@oosterhof.net>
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

TRY_CHMOD_HELP_MSG = b"Try 'base64 --help' for more information.\n"
PROMPT = b"root@unitTest:~# "


class ShellBase64CommandTests(unittest.TestCase):
    """Tests for cowrie/commands/base64.py"""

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

    def test_base64_command_001(self) -> None:
        self.proto.lineReceived(b"echo cowrie | base64")
        self.assertEqual(self.tr.value(), b"Y293cmllCg==\n" + PROMPT)

    def test_base64_command_002(self) -> None:
        self.proto.lineReceived(b"echo Y293cmllCg== | base64 -d")
        self.assertEqual(self.tr.value(), b"cowrie\n" + PROMPT)

    def test_base64_empty_stdin(self) -> None:
        self.proto.lineReceived(b"printf '' | base64")
        self.assertEqual(self.tr.value(), PROMPT)
        self.tr.clear()
        self.proto.lineReceived(b"printf '' | base64 -d")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_base64_empty_file(self) -> None:
        self.proto.lineReceived(b"base64 /dev/null")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_base64_wraps_at_76_columns(self) -> None:
        self.proto.lineReceived(b"printf '%0100d' 0 | tr 0 a | base64")
        self.assertEqual(
            self.tr.value(),
            b"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFh\n"
            b"YWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYQ==\n" + PROMPT,
        )

    def test_base64_wrap_option(self) -> None:
        for line, expected in (
            (
                b"echo cowrie | base64 -w 4",
                b"Y293\ncmll\nCg==\n",
            ),
            (
                b"echo cowrie | base64 --wrap=5",
                b"Y293c\nmllCg\n==\n",
            ),
            (
                b"echo cowrie | base64 -w0",
                b"Y293cmllCg==",
            ),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_base64_invalid_wrap_size(self) -> None:
        for size in (b"x", b"-1", b"1_0"):
            with self.subTest(size=size):
                self.tr.clear()
                self.proto.lineReceived(b"echo cowrie | base64 -w " + size)
                self.assertEqual(
                    self.tr.value(),
                    b"base64: invalid wrap size: '" + size + b"'\n" + PROMPT,
                )
                self.tr.clear()
                self.proto.lineReceived(b"echo $?")
                self.assertEqual(self.tr.value(), b"1\n" + PROMPT)
