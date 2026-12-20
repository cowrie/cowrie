# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the dd command: stdin input, bs/count limiting, and
# ABOUTME: operand validation.

from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.commands.dd import abbreviated, rate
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


class ShellDdStatisticsTests(unittest.TestCase):
    """What dd reports on stderr, compared with GNU dd 9.1 of Debian 12."""

    TIME_AND_RATE = rb"[0-9.e-]+ s, [0-9.]+ [kMG]B/s\n"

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

    def test_one_whole_block_of_a_file(self) -> None:
        # The line a loader reads the head of a program with.
        self.run_line(b"printf '%0100d' 7 > /tmp/s")
        out = self.run_line(b"dd bs=52 count=1 if=/tmp/s >/dev/null")
        self.assertRegex(
            out,
            rb"^1\+0 records in\n1\+0 records out\n52 bytes copied, "
            + self.TIME_AND_RATE
            + PROMPT
            + b"$",
        )

    def test_a_partial_block_is_counted_apart(self) -> None:
        out = self.run_line(b"printf '0123456789\\n' | dd bs=4 >/dev/null")
        self.assertRegex(out, rb"^2\+1 records in\n2\+1 records out\n11 bytes copied, ")

    def test_nothing_copied(self) -> None:
        out = self.run_line(b"printf '' | dd >/dev/null")
        self.assertRegex(
            out,
            rb"^0\+0 records in\n0\+0 records out\n0 bytes copied, [0-9.e-]+ s, "
            rb"0\.0 kB/s\n",
        )

    def test_the_statistics_are_not_on_stdout(self) -> None:
        out = self.run_line(b"printf 'abc' | dd 2>/dev/null")
        self.assertEqual(out, b"abc" + PROMPT)

    def test_the_time_differs_from_call_to_call(self) -> None:
        seen = {
            self.run_line(b"printf 'abc' | dd >/dev/null").split(b"copied, ")[1]
            for _ in range(5)
        }
        self.assertGreater(len(seen), 1)

    def test_bytes_are_abbreviated_as_gnu_dd_does(self) -> None:
        for count, text in (
            (52, ""),
            (1000, " (1.0 kB)"),
            (1024, " (1.0 kB, 1.0 KiB)"),
            (5000, " (5.0 kB, 4.9 KiB)"),
            (1048576, " (1.0 MB, 1.0 MiB)"),
            (123456789, " (123 MB, 118 MiB)"),
            (1000000000, " (1.0 GB, 954 MiB)"),
        ):
            with self.subTest(count=count):
                self.assertEqual(abbreviated(count), text)
        # Bytes, the seconds a real dd printed, and the rate it printed.
        for count, seconds, text in (
            (0, 1.134e-05, "0.0 kB/s"),
            (11, 1.2021e-05, "915 kB/s"),
            (52, 9.771e-06, "5.3 MB/s"),
            (300, 1.5251e-05, "19.7 MB/s"),
            (2000, 1.9952e-05, "100 MB/s"),
            (1048576, 9.7255e-05, "10.8 GB/s"),
        ):
            with self.subTest(count=count):
                self.assertEqual(rate(count, seconds), text)

    def test_a_file_that_is_missing(self) -> None:
        out = self.run_line(b"dd if=/nonexistent; echo $?")
        self.assertEqual(
            out,
            b"dd: failed to open '/nonexistent': No such file or directory\n1\n"
            + PROMPT,
        )

    def test_a_directory_fails_at_the_first_read(self) -> None:
        out = self.run_line(b"dd if=/etc; echo $?")
        self.assertRegex(
            out,
            rb"^dd: error reading '/etc': Is a directory\n0\+0 records in\n"
            rb"0\+0 records out\n0 bytes copied, .*\n1\n",
        )

    def test_an_operand_dd_does_not_know(self) -> None:
        for operand in (b"bogus", b"foo=1"):
            with self.subTest(operand=operand):
                out = self.run_line(b"dd " + operand)
                self.assertEqual(
                    out,
                    b"dd: unrecognized operand '"
                    + operand
                    + b"'\nTry 'dd --help' for more information.\n"
                    + PROMPT,
                )
