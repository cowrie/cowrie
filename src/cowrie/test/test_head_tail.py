# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: head and tail must accept GNU coreutils' option forms (-NUM, -n -NUM,
# ABOUTME: +NUM) and read piped input with no arguments, matching GNU output.

from __future__ import annotations

import os
import unittest

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "
TMP_PROMPT = b"root@unitTest:/tmp# "


class HeadTailTests(unittest.TestCase):
    """Expected output is what GNU coreutils 9 prints for the same line."""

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
        self.assertTrue(output.endswith(PROMPT), output)
        return output[: -len(PROMPT)]

    def test_head_reads_piped_input_without_arguments(self) -> None:
        self.assertEqual(self.run_line(b"printf 'a\\nb\\n' | head"), b"a\nb\n")

    def test_head_obsolete_count(self) -> None:
        self.assertEqual(self.run_line(b"printf 'a\\nb\\nc\\n' | head -2"), b"a\nb\n")

    def test_head_negative_count_drops_trailing_lines(self) -> None:
        self.assertEqual(
            self.run_line(b"printf 'a\\nb\\nc\\n' | head -n -1"), b"a\nb\n"
        )

    def test_head_bytes(self) -> None:
        self.assertEqual(self.run_line(b"printf 'abcdef' | head -c 3"), b"abc")
        self.assertEqual(self.run_line(b"printf 'abcdef' | head -c -2"), b"abcd")

    def test_head_keeps_a_missing_final_newline_missing(self) -> None:
        self.assertEqual(self.run_line(b"printf 'a\\nb' | head -n 5"), b"a\nb")

    def test_head_count_with_suffix(self) -> None:
        self.assertEqual(
            self.run_line(b"printf 'a\\nb\\nc\\n' | head -n 2k"), b"a\nb\nc\n"
        )

    def test_head_invalid_count(self) -> None:
        self.assertEqual(
            self.run_line(b"printf 'a\\n' | head -n x; echo rc=$?"),
            b"head: invalid number of lines: 'x'\nrc=1\n",
        )

    def test_head_missing_file(self) -> None:
        self.assertEqual(
            self.run_line(b"head -1 /nonexist; echo rc=$?"),
            b"head: cannot open '/nonexist' for reading: "
            b"No such file or directory\nrc=1\n",
        )

    def test_tail_reads_piped_input_without_arguments(self) -> None:
        self.assertEqual(self.run_line(b"printf 'a\\nb\\n' | tail"), b"a\nb\n")

    def test_tail_obsolete_count(self) -> None:
        self.assertEqual(self.run_line(b"printf 'a\\nb\\nc\\n' | tail -1"), b"c\n")

    def test_tail_from_line(self) -> None:
        self.assertEqual(
            self.run_line(b"printf 'a\\nb\\nc\\n' | tail -n +2"), b"b\nc\n"
        )

    def test_tail_bytes(self) -> None:
        self.assertEqual(self.run_line(b"printf 'abcdef' | tail -c 2"), b"ef")

    def test_tail_keeps_a_missing_final_newline_missing(self) -> None:
        self.assertEqual(self.run_line(b"printf 'a\\nb' | tail -n 1"), b"b")

    def test_tail_obsolete_plus_count(self) -> None:
        self.assertEqual(self.run_line(b"printf 'a\\nb\\nc\\n' | tail +2"), b"b\nc\n")
        self.assertEqual(
            self.run_line(b"printf 'a\\nb\\nc\\n' | tail +0"), b"a\nb\nc\n"
        )

    def test_obsolete_byte_and_line_counts(self) -> None:
        self.assertEqual(self.run_line(b"printf 'abcdef' | tail -2c"), b"ef")
        self.assertEqual(self.run_line(b"printf 'abcdef' | tail +3c"), b"cdef")
        self.assertEqual(self.run_line(b"printf 'abcdef' | head -2c"), b"ab")
        self.assertEqual(self.run_line(b"printf 'a\\nb\\nc\\n' | head -2l"), b"a\nb\n")
        self.assertEqual(self.run_line(b"printf 'a\\nb\\nc\\n' | tail -2l"), b"b\nc\n")

    def test_head_plus_count_is_a_file_name(self) -> None:
        self.assertEqual(
            self.run_line(b"printf 'a\\n' | head +2; echo rc=$?"),
            b"head: cannot open '+2' for reading: No such file or directory\nrc=1\n",
        )

    def test_tail_missing_file(self) -> None:
        self.assertEqual(
            self.run_line(b"tail /nonexist; echo rc=$?"),
            b"tail: cannot open '/nonexist' for reading: "
            b"No such file or directory\nrc=1\n",
        )


class HeadTailHeaderTests(unittest.TestCase):
    """Headers as GNU coreutils 9.4 prints them for -q, -v and several inputs."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.proto.lineReceived(b"cd /tmp")
        self.proto.lineReceived(b"printf '1\\n2\\n' > a")
        self.proto.lineReceived(b"printf 'x\\n' > b")

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        self.assertTrue(output.endswith(TMP_PROMPT), output)
        return output[: -len(TMP_PROMPT)]

    def test_quiet_and_verbose(self) -> None:
        for line, expected in (
            (b"head a b", b"==> a <==\n1\n2\n\n==> b <==\nx\n"),
            (b"head -q a b", b"1\n2\nx\n"),
            (b"head --silent -n1 a b", b"1\nx\n"),
            (b"head -v a", b"==> a <==\n1\n2\n"),
            (b"head --verbose -c1 a", b"==> a <==\n1"),
            (b"head -q -v a", b"==> a <==\n1\n2\n"),
            (b"head -v -q a b", b"1\n2\nx\n"),
            (b"tail -q a b", b"1\n2\nx\n"),
            (b"tail -v -n1 a", b"==> a <==\n2\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self.run_line(line), expected)

    def test_standard_input(self) -> None:
        for line, expected in (
            (b"cat b | head -v", b"==> standard input <==\nx\n"),
            (
                b"cat b | head - a",
                b"==> standard input <==\nx\n\n==> a <==\n1\n2\n",
            ),
            (b"cat b | tail -q - a", b"x\n1\n2\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self.run_line(line), expected)

    def test_no_header_for_a_file_that_cannot_be_opened(self) -> None:
        self.assertEqual(
            self.run_line(b"head a nonexist b; echo rc=$?"),
            b"==> a <==\n1\n2\n"
            b"head: cannot open 'nonexist' for reading: No such file or directory\n"
            b"\n==> b <==\nx\nrc=1\n",
        )
        self.assertEqual(
            self.run_line(b"tail -v nonexist"),
            b"tail: cannot open 'nonexist' for reading: No such file or directory\n",
        )

    def test_header_before_a_directory_error(self) -> None:
        self.assertEqual(
            self.run_line(b"head -v /tmp"),
            b"==> /tmp <==\nhead: error reading '/tmp': Is a directory\n",
        )

    def test_tail_of_the_last_zero_opens_nothing(self) -> None:
        """GNU tail exits before it opens any input when asked for the last
        0 lines or bytes: no header, no error for a missing file."""
        for line, expected in (
            (b"tail -n0 a b; echo rc=$?", b"rc=0\n"),
            (b"tail -c0 -v a; echo rc=$?", b"rc=0\n"),
            (b"tail -n1 -n0 a b; echo rc=$?", b"rc=0\n"),
            (b"tail -n0 nonexist a; echo rc=$?", b"rc=0\n"),
            (b"tail -n 0 /tmp; echo rc=$?", b"rc=0\n"),
            (b"cat b | tail -n0 -v - a; echo rc=$?", b"rc=0\n"),
            (b"tail -n +0 a b", b"==> a <==\n1\n2\n\n==> b <==\nx\n"),
            (b"tail -n0 -n1 a b", b"==> a <==\n2\n\n==> b <==\nx\n"),
            (b"head -n0 a b", b"==> a <==\n\n==> b <==\n"),
            (b"tail -f -n0 a b", b"==> a <==\n\n==> b <==\n"),
            # With no input named and none piped in, it does not wait for
            # the terminal either.
            (b"tail -n0; echo rc=$?", b"rc=0\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self.run_line(line), expected)


if __name__ == "__main__":
    unittest.main()
