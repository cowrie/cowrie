# SPDX-FileCopyrightText: 2026 Dhyey Patel
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the du command: it counts the operand it is given,
# ABOUTME: in blocks, with -a, -s, -h, -c and --max-depth as GNU du does.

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


class ShellDuCommandTests(unittest.TestCase):
    """A directory with one small file: the file takes one 4K block and
    the directory another, so du reports 8 (KiB) for the directory."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()
        self.run_line(b"mkdir dutest; echo hello > dutest/a.txt")

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line + b"\n")
        output: bytes = self.tr.value()
        self.assertTrue(output.endswith(PROMPT), output)
        return output[: -len(PROMPT)]

    def test_counts_the_operand(self) -> None:
        self.assertEqual(self.run_line(b"du dutest"), b"8\tdutest\n")

    def test_file_operand(self) -> None:
        self.assertEqual(self.run_line(b"du dutest/a.txt"), b"4\tdutest/a.txt\n")

    def test_all_shows_files(self) -> None:
        self.assertEqual(
            self.run_line(b"du -a dutest"), b"4\tdutest/a.txt\n8\tdutest\n"
        )

    def test_summarize_and_human(self) -> None:
        self.assertEqual(self.run_line(b"du -sh dutest"), b"8.0K\tdutest\n")

    def test_bytes_counts_apparent_size(self) -> None:
        # The file holds "hello\n" and the directory entry is 4096 bytes.
        self.assertEqual(self.run_line(b"du -b dutest"), b"4102\tdutest\n")

    def test_total(self) -> None:
        self.assertEqual(
            self.run_line(b"du -c dutest dutest/a.txt"),
            b"8\tdutest\n4\tdutest/a.txt\n12\ttotal\n",
        )

    def test_max_depth_zero(self) -> None:
        self.assertEqual(self.run_line(b"du --max-depth=0 dutest"), b"8\tdutest\n")

    def test_missing_operand_is_an_error(self) -> None:
        self.assertEqual(
            self.run_line(b"du nosuchdir; echo $?"),
            b"du: cannot access 'nosuchdir': No such file or directory\n1\n",
        )

    def test_invalid_option_is_an_error(self) -> None:
        self.assertEqual(
            self.run_line(b"du --bogus; echo $?"),
            b"du: unrecognized option '--bogus'\n"
            b"Try 'du --help' for more information.\n1\n",
        )

    def test_summarize_and_all_conflict(self) -> None:
        self.assertEqual(
            self.run_line(b"du -sa dutest; echo $?"),
            b"du: cannot both summarize and show all entries\n"
            b"Try 'du --help' for more information.\n1\n",
        )
