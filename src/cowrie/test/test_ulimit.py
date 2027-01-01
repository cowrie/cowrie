# SPDX-FileCopyrightText: 2026 Dhyey Patel
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the ulimit builtin: it reports the session limits
# ABOUTME: as bash does, and a limit set in the session stays set.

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


class ShellUlimitCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line + b"\n")
        output: bytes = self.tr.value()
        self.assertTrue(output.endswith(PROMPT), output)
        return output[: -len(PROMPT)]

    def test_plain_ulimit_is_file_size(self) -> None:
        self.assertEqual(self.run_line(b"ulimit"), b"unlimited\n")

    def test_open_files(self) -> None:
        self.assertEqual(self.run_line(b"ulimit -n"), b"1024\n")
        self.assertEqual(self.run_line(b"ulimit -Hn"), b"524288\n")

    def test_core_file_size(self) -> None:
        self.assertEqual(self.run_line(b"ulimit -c"), b"0\n")

    def test_all_lists_every_resource(self) -> None:
        output = self.run_line(b"ulimit -a")
        self.assertIn(b"open files                          (-n) 1024\n", output)
        self.assertIn(b"stack size                  (kbytes, -s) 8192\n", output)
        self.assertEqual(len(output.splitlines()), 17)

    def test_set_limit_stays_for_the_session(self) -> None:
        self.assertEqual(self.run_line(b"ulimit -n 4096; ulimit -n"), b"4096\n")

    def test_invalid_option(self) -> None:
        output = self.run_line(b"ulimit -Z; echo $?")
        self.assertIn(b"ulimit: -Z: invalid option\n", output)
        self.assertTrue(output.endswith(b"2\n"), output)

    def test_invalid_number(self) -> None:
        output = self.run_line(b"ulimit -n abc; echo $?")
        self.assertIn(b"ulimit: abc: invalid number\n", output)
        self.assertTrue(output.endswith(b"1\n"), output)
