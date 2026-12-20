# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for what ping says when it cannot start: no destination, a
# ABOUTME: count it cannot use. Compared with iputils 20221126 of Debian 12.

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


class ShellPingRefusalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        return output

    def test_no_destination(self) -> None:
        self.assertEqual(
            self.run_line(b"ping; echo $?"),
            b"ping: usage error: Destination address required\n1\n" + PROMPT,
        )

    def test_the_message_is_on_stderr(self) -> None:
        self.assertEqual(self.run_line(b"ping 2>/dev/null; echo $?"), b"1\n" + PROMPT)

    def test_a_count_that_is_no_number(self) -> None:
        self.assertEqual(
            self.run_line(b"ping -c x 127.0.0.1; echo $?"),
            b"ping: invalid argument: 'x'\n1\n" + PROMPT,
        )

    def test_a_count_of_zero(self) -> None:
        self.assertEqual(
            self.run_line(b"ping -c 0 127.0.0.1; echo $?"),
            b"ping: invalid argument: '0': out of range: "
            b"1 <= value <= 9223372036854775807\n1\n" + PROMPT,
        )

    def test_a_count_before_the_destination(self) -> None:
        # "-c" takes the number after it; the destination is what follows.
        out = self.run_line(b"ping -c 1 192.0.2.1")
        self.assertTrue(
            out.startswith(b"PING 192.0.2.1 (192.0.2.1) 56(84) bytes of data.\n"), out
        )
