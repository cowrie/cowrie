# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the sort command, driven through the protocol. Expected
# ABOUTME: output and exit codes are those of GNU sort 9.1 in the C locale.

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


class SortTests(unittest.TestCase):
    """sort, run through the shell."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, line: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line.encode())
        value = bytes(self.tr.value())
        if value.endswith(PROMPT):
            value = value[: -len(PROMPT)]
        return value

    def test_sorts_lines_as_bytes(self) -> None:
        """Upper case sorts before lower case and "10" before "9"."""
        for line, expected in (
            ("printf 'b\\na\\nc\\n' | sort", b"a\nb\nc\n"),
            ("printf 'b\\na\\nc' | sort", b"a\nb\nc\n"),
            ("printf 'b\\nB\\na\\nA\\n10\\n9\\n' | sort", b"10\n9\nA\nB\na\nb\n"),
            ("printf '  b\\n a\\nc\\n' | sort", b"  b\n a\nc\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_ordering_options(self) -> None:
        for line, expected in (
            ("printf 'b\\nB\\na\\nA\\n10\\n9\\n' | sort -r", b"b\na\nB\nA\n9\n10\n"),
            ("printf 'b\\nB\\na\\nA\\n' | sort -f", b"A\na\nB\nb\n"),
            ("printf '10\\n9\\n2\\n33\\n1\\n' | sort -n", b"1\n2\n9\n10\n33\n"),
            ("printf '10\\n9\\n2\\n33\\n1\\n' | sort -rn", b"33\n10\n9\n2\n1\n"),
            ("printf '10\\n9\\n2\\n33\\n1\\n' | sort -n -r", b"33\n10\n9\n2\n1\n"),
            (
                "printf '10 b\\n9 a\\nx\\n-3\\n 2\\n2.5\\n2.25\\n\\n' | sort -n",
                b"-3\n\nx\n 2\n2.25\n2.5\n9 a\n10 b\n",
            ),
            (
                "printf '1 b\\n1 a\\n01 c\\n1.0 d\\n' | sort -n",
                b"01 c\n1 a\n1 b\n1.0 d\n",
            ),
            ("printf 'x 10\\ny 9\\nz 2\\n' | sort -nk2", b"z 2\ny 9\nx 10\n"),
            ("printf 'x 10\\ny 9\\nz 2\\n' | sort -rnk2", b"x 10\ny 9\nz 2\n"),
            ("printf 'b\\na\\n' | sort --reverse", b"b\na\n"),
            ("printf '1K\\n2M\\n3\\n' | sort -h", b"3\n1K\n2M\n"),
            ("printf '1e2\\n2\\n10\\n' | sort -h", b"1e2\n2\n10\n"),
            (
                "printf '1K\\n2m\\n3\\n1k\\n1g\\n' | sort -h",
                b"1g\n2m\n3\n1K\n1k\n",
            ),
            ("printf 'a1\\na10\\na2\\n' | sort -V", b"a1\na2\na10\n"),
            ("printf 'B\\na\\nC\\n' | sort -d", b"B\nC\na\n"),
            ("printf '  b\\n a\\nc\\n' | sort -b", b" a\n  b\nc\n"),
            ("printf '0x1\\n1e2\\n5\\n+3\\n' | sort -n", b"+3\n0x1\n1e2\n5\n"),
            ("printf '0x1\\n1e2\\n5\\n+3\\n' | sort -g", b"0x1\n+3\n5\n1e2\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_keys_and_field_separator(self) -> None:
        """Without -t a field starts with the blanks in front of it."""
        for line, expected in (
            ("printf 'x 3\\ny 1\\nz 2\\n' | sort -k2", b"y 1\nz 2\nx 3\n"),
            ("printf 'x 3\\ny 1\\nz 2\\n' | sort -k 2", b"y 1\nz 2\nx 3\n"),
            (
                "printf 'x 3 a\\ny 1 b\\nz 1 a\\n' | sort -k2,2",
                b"y 1 b\nz 1 a\nx 3 a\n",
            ),
            ("printf 'x 10\\ny 9\\nz 2\\n' | sort -k2n", b"z 2\ny 9\nx 10\n"),
            ("printf 'x 10\\ny 9\\nz 2\\n' | sort -k2 -n", b"z 2\ny 9\nx 10\n"),
            ("printf 'x 10\\ny 9\\nz 2\\n' | sort -k2nr", b"x 10\ny 9\nz 2\n"),
            ("printf 'c:3\\na:10\\nb:2\\n' | sort -t: -k2", b"a:10\nb:2\nc:3\n"),
            ("printf 'c:3\\na:10\\nb:2\\n' | sort -t : -k 2 -n", b"b:2\nc:3\na:10\n"),
            ("printf 'c:3\\na:10\\nb:2\\n' | sort -t: -k2n", b"b:2\nc:3\na:10\n"),
            (
                "printf 'c:3:x\\na:10:y\\nb:2:z\\n' | sort -t: -k3",
                b"c:3:x\na:10:y\nb:2:z\n",
            ),
            ("printf 'b  2\\na 2\\nc 1\\n' | sort -k2", b"b  2\nc 1\na 2\n"),
            ("printf 'b  2\\na 2\\nc 1\\n' | sort -b -k2", b"c 1\na 2\nb  2\n"),
            ("printf 'x\\n' | sort -k5", b"x\n"),
            ("printf 'b a\\na b\\n' | sort --key=2", b"b a\na b\n"),
            ("printf 'b:a\\na:b\\n' | sort --field-separator=: --key=2", b"b:a\na:b\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_a_key_with_only_b_does_not_take_the_global_ordering(self) -> None:
        for line, expected in (
            ("printf 'x 10\\ny 9\\nz 2\\n' | sort -n -k2b", b"x 10\nz 2\ny 9\n"),
            ("printf 'x 10\\ny 9\\nz 2\\n' | sort -n -k2,2b", b"x 10\nz 2\ny 9\n"),
            ("printf 'x 10\\ny 9\\nz 2\\n' | sort -r -k2b", b"x 10\nz 2\ny 9\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_long_options_the_help_text_names(self) -> None:
        for line, expected in (
            ("printf 'a10\\na2\\n' | sort --version-sort", b"a2\na10\n"),
            ("printf '1e1\\n9\\n' | sort --general-numeric-sort", b"9\n1e1\n"),
            ("printf 'b\\na\\n' | sort --parallel=2 --buffer-size=1M", b"a\nb\n"),
            ("printf 'b\\na\\n' | sort --temporary-directory=/tmp", b"a\nb\n"),
            ("printf 'b\\na\\n' | sort --batch-size=4", b"a\nb\n"),
            ("printf 'b\\na\\n' | sort --compress-program=gzip", b"a\nb\n"),
            ("printf 'b\\na\\n' | sort --dictionary-order", b"a\nb\n"),
            ("printf 'b\\na\\n' | sort --ignore-nonprinting", b"a\nb\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_unique_and_stable(self) -> None:
        """-u keeps the first line of each run of equal keys."""
        for line, expected in (
            ("printf 'b\\nB\\na\\nA\\na\\n' | sort -u", b"A\nB\na\nb\n"),
            ("printf 'b\\nB\\na\\nA\\na\\n' | sort -fu", b"a\nb\n"),
            ("printf '1 b\\n1 a\\n01 c\\n1.0 d\\n' | sort -nu", b"1 b\n"),
            ("printf 'b\\na\\nb\\n' | sort --unique", b"a\nb\n"),
            ("printf '2\\n10\\n' | sort --numeric-sort", b"2\n10\n"),
            ("printf 'a 1\\nb 1\\na 2\\n' | sort -u -k2,2", b"a 1\na 2\n"),
            ("printf 'a 1\\nb 1\\na 2\\n' | sort -s -k2,2", b"a 1\nb 1\na 2\n"),
            ("printf 'b 1\\na 1\\n' | sort -s -k2,2", b"b 1\na 1\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_errors(self) -> None:
        for line, expected in (
            (
                "sort nosuchfile; echo rc=$?",
                b"sort: cannot read: nosuchfile: No such file or directory\nrc=2\n",
            ),
            (
                "sort /etc; echo rc=$?",
                b"sort: read failed: /etc: Is a directory\nrc=2\n",
            ),
            (
                "sort -y; echo rc=$?",
                b"sort: option requires an argument -- 'y'\nTry 'sort --help' for more information.\nrc=2\n",
            ),
            (
                "sort --bogus; echo rc=$?",
                b"sort: unrecognized option '--bogus'\nTry 'sort --help' for more information.\nrc=2\n",
            ),
            (
                "sort -k; echo rc=$?",
                b"sort: option requires an argument -- 'k'\nTry 'sort --help' for more information.\nrc=2\n",
            ),
            (
                "sort -k0; echo rc=$?",
                b"sort: field number is zero: invalid field specification '0'\nrc=2\n",
            ),
            ("sort -t ab; echo rc=$?", b"sort: multi-character tab 'ab'\nrc=2\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_check_and_stdin(self) -> None:
        for line, expected in (
            ("sort </dev/null; echo rc=$?", b"rc=0\n"),
            ("printf 'b\\na\\n' | sort - ; echo rc=$?", b"a\nb\nrc=0\n"),
            ("printf 'a\\nb\\n' | sort -c; echo rc=$?", b"rc=0\n"),
            (
                "printf 'b\\na\\n' | sort -c; echo rc=$?",
                b"sort: -:2: disorder: a\nrc=1\n",
            ),
            ("printf 'b\\na\\n' | sort -C; echo rc=$?", b"rc=1\n"),
            ("printf 'a\\nb\\n' | sort -C; echo rc=$?", b"rc=0\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_files(self) -> None:
        self._run("printf 'b\\na\\n' > one; printf 'c\\na\\n' > two")
        self.assertEqual(self._run("sort one two"), b"a\na\nb\nc\n")
        self.assertEqual(self._run("sort -u one two"), b"a\nb\nc\n")
        self.assertEqual(
            self._run("printf 'z\\n' | sort one - two"), b"a\na\nb\nc\nz\n"
        )
        self.assertEqual(
            self._run("sort -c one; echo rc=$?"), b"sort: one:2: disorder: a\nrc=1\n"
        )
        self.assertEqual(
            self._run("sort one nosuchfile; echo rc=$?"),
            b"sort: cannot read: nosuchfile: No such file or directory\nrc=2\n",
        )

    def test_output_file(self) -> None:
        self.assertEqual(
            self._run("printf 'b\\na\\n' | sort -o out; echo rc=$?; ls out"),
            b"rc=0\nout\n",
        )
        self.assertEqual(
            self._run("sort -o /nodir/out </dev/null; echo rc=$?"),
            b"sort: open failed: /nodir/out: No such file or directory\nrc=2\n",
        )

    def test_lines_typed_at_the_terminal_are_sorted_at_end_of_file(self) -> None:
        self.assertEqual(self._run("sort"), b"")
        self.proto.lineReceived(b"b")
        self.proto.lineReceived(b"a")
        self.tr.clear()
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"a\nb\n" + PROMPT)

    def test_help_and_version(self) -> None:
        self.assertTrue(self._run("sort --help").startswith(b"Usage: sort [OPTION]"))
        self.assertTrue(
            self._run("sort --version").startswith(b"sort (GNU coreutils) 9.1\n")
        )

    def test_a_run_of_digits_of_any_length_is_a_number(self) -> None:
        """Python refuses to convert a text of more than 4300 digits."""
        digits = "9" * 5000
        for line, expected in (
            (f"printf '{digits}\\n10\\n9\\n' | sort -V | head -2", b"9\n10\n"),
            (f"printf '9\\n{digits}\\n' | sort -cV; echo rc=$?", b"rc=0\n"),
            (f"printf 'b a\\na b\\n' | sort -k {digits}", b"a b\nb a\n"),
            (f"printf 'b a\\na b\\n' | sort -k 2.{digits}", b"a b\nb a\n"),
            (f"printf 'b a\\na b\\n' | sort -k 2,{digits}", b"b a\na b\n"),
            (f"printf 'b a\\na b\\n' | sort -k 2,2.{digits}", b"b a\na b\n"),
        ):
            with self.subTest(line=line[-30:]):
                self.assertEqual(self._run(line), expected)

    def test_general_numeric_takes_a_hexadecimal_number_of_any_size(self) -> None:
        digits = "f" * 400
        self.assertEqual(
            self._run(
                f"printf '0x{digits}\\n5\\n-0x{digits}\\n' | sort -g | head -c 9"
            ),
            b"-0xffffff",
        )
        self.assertEqual(
            self._run(f"printf '0x{digits}\\n5\\n-0x{digits}\\n' | sort -g | tail -2"),
            f"5\n0x{digits}\n".encode(),
        )

    def test_a_tool_check_runs_it_without_input(self) -> None:
        # A script sent over SSH tests each tool it needs this way.
        self.assertEqual(self._run("sort </dev/null >/dev/null 2>&1; echo $?"), b"0\n")


if __name__ == "__main__":
    unittest.main()
