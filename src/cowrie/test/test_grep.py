# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from cowrie.shell.matching import MatchBudget
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellGrepCommandTests(unittest.TestCase):
    """Test for the grep command in cowrie/commands/fs.py."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def test_grep_pipe_match(self) -> None:
        self.proto.lineReceived(b"echo hello | grep hell\n")
        self.assertEqual(self.tr.value(), b"hello\n" + PROMPT)

    def test_grep_pipe_no_match(self) -> None:
        self.proto.lineReceived(b"echo hello | grep zzz\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_grep_pipe_ignore_case_match(self) -> None:
        self.proto.lineReceived(b"echo HELLO | grep -i hell\n")
        self.assertEqual(self.tr.value(), b"HELLO\n" + PROMPT)

    def test_grep_pipe_ignore_case_no_match(self) -> None:
        self.proto.lineReceived(b"echo HELLO | grep -i zzz\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_grep_pipe_exit_code_match(self) -> None:
        self.proto.lineReceived(b"echo hello | grep hell; echo $?\n")
        self.assertEqual(self.tr.value(), b"hello\n0\n" + PROMPT)

    def test_grep_pipe_exit_code_no_match(self) -> None:
        # grep returns 1 when nothing matched (issue: previously always 0).
        self.proto.lineReceived(b"echo hello | grep zzz; echo $?\n")
        self.assertEqual(self.tr.value(), b"1\n" + PROMPT)

    def test_grep_file(self) -> None:
        self.proto.lineReceived(b"grep root /etc/passwd\n")
        self.assertEqual(self.tr.value(), b"root:x:0:0:root:/root:/bin/bash\n" + PROMPT)

    def test_grep_stdin_match_then_ctrl_c(self) -> None:
        # With no file and no pipe, grep reads stdin: matching lines echo back,
        # non-matching lines are silent. CTRL-C interrupts.
        self.proto.lineReceived(b"grep foo\n")
        self.proto.lineReceived(b"foobar\n")
        self.proto.lineReceived(b"baz\n")
        self.proto.handle_CTRL_C()
        self.assertEqual(self.tr.value(), b"foobar\n^C\n" + PROMPT)

    def test_grep_stdin_ctrl_d_exit_code_match(self) -> None:
        self.proto.lineReceived(b"grep foo\n")
        self.proto.lineReceived(b"foobar\n")
        self.proto.handle_CTRL_D()
        self.proto.lineReceived(b"echo $?\n")
        self.assertEqual(self.tr.value(), b"foobar\n" + PROMPT + b"0\n" + PROMPT)

    def test_grep_stdin_ctrl_d_exit_code_no_match(self) -> None:
        self.proto.lineReceived(b"grep foo\n")
        self.proto.lineReceived(b"bar\n")
        self.proto.handle_CTRL_D()
        self.proto.lineReceived(b"echo $?\n")
        self.assertEqual(self.tr.value(), PROMPT + b"1\n" + PROMPT)

    def test_grep_invalid_pattern_piped(self) -> None:
        """A pattern that is not a valid regex is an error, not a wedged
        shell: the pattern is attacker input on every grep path."""
        self.proto.lineReceived(b"echo hello | grep '['; echo $?\n")
        self.assertEqual(
            self.tr.value(), b"grep: Invalid regular expression\n2\n" + PROMPT
        )

    def test_grep_invalid_pattern_file(self) -> None:
        self.proto.lineReceived(b"grep 'a(' /etc/passwd\n")
        value = self.tr.value()
        self.assertIn(b"grep: Invalid regular expression", value)
        self.assertTrue(value.endswith(PROMPT))

    def test_grep_invalid_pattern_stdin(self) -> None:
        """The stdin path must reject the pattern up front rather than
        waiting for a line to fail on."""
        self.proto.lineReceived(b"grep '['\n")
        self.assertEqual(
            self.tr.value(), b"grep: Invalid regular expression\n" + PROMPT
        )

    def test_grep_no_args_shows_usage(self) -> None:
        self.proto.lineReceived(b"grep\n")
        value = self.tr.value()
        self.assertIn(b"usage: grep", value)
        self.assertTrue(value.endswith(PROMPT))

    def test_grep_m1_is_accepted(self) -> None:
        # GNU grep treats -m1 as --max-count=1. Attackers use this in recon
        # (e.g. grep -m1 -E '^model name' /proc/cpuinfo).
        self.proto.lineReceived(b"echo hello | grep -m1 hell\n")
        self.assertEqual(self.tr.value(), b"hello\n" + PROMPT)

    def test_grep_m1_stops_after_first_match(self) -> None:
        self.proto.lineReceived(
            b"echo hello > gtxt; echo hello >> gtxt; grep -m1 hello gtxt\n"
        )
        self.assertEqual(self.tr.value(), b"hello\n" + PROMPT)

    def test_grep_quiet_prints_nothing(self) -> None:
        # -q is common in scripts: `grep -q root /etc/passwd && ...`. It
        # prints nothing; any match exits 0, even if another file failed.
        for line, expected in (
            (b"grep -q root /etc/passwd; echo $?", b"0\n"),
            (b"echo hello | grep -q hell; echo $?", b"0\n"),
            (b"grep -q zzzzqqq /etc/passwd; echo $?", b"1\n"),
            (b"grep --quiet root /etc/passwd; echo $?", b"0\n"),
            (b"grep -q root /nonexistent /etc/passwd 2>/dev/null; echo $?", b"0\n"),
            (b"grep -q zzz /nonexistent /etc/passwd 2>/dev/null; echo $?", b"2\n"),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_grep_final_newline_is_not_an_empty_line(self) -> None:
        """The newline that ends a file's last line does not start another,
        empty line that a pattern could match."""
        self.proto.lineReceived(b"echo a > g1; echo b >> g1; grep '' g1\n")
        self.assertEqual(self.tr.value(), b"a\nb\n" + PROMPT)

    def test_grep_count(self) -> None:
        """-c prints the number of matching lines instead of the lines.
        Expected output is from GNU grep 3.12."""
        self.proto.lineReceived(b"printf 'ab\\nc\\nab\\n' > g1; echo x > g2\n")
        for line, expected in (
            (b"grep -c processor /proc/cpuinfo", b"2\n"),
            (b"grep -c ab g1; echo $?", b"2\n0\n"),
            (b"grep -c zzz g1; echo $?", b"0\n1\n"),
            (b"grep -c '' g1", b"3\n"),
            (b"grep -c ab /root/g1 /root/g2", b"/root/g1:2\n/root/g2:0\n"),
            (b"grep -c -m1 ab g1", b"1\n"),
            (b"grep -cq ab g1; echo $?", b"0\n"),
            (b"printf 'a\\nb\\na\\n' | grep -c a", b"2\n"),
            (
                b"grep -c ab /root/g1 /missing; echo $?",
                b"/root/g1:2\ngrep: /missing: No such file or directory\n2\n",
            ),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_grep_names_files_as_typed(self) -> None:
        """Errors and -c prefixes show the file name as given, not the path
        it resolves to."""
        self.proto.lineReceived(b"echo ab > g1; echo x > g2\n")
        for line, expected in (
            (b"grep -c ab g1 g2", b"g1:1\ng2:0\n"),
            (b"grep ab missing", b"grep: missing: No such file or directory\n"),
            (
                b"grep -c ab g1 missing",
                b"g1:1\ngrep: missing: No such file or directory\n",
            ),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_grep_count_stdin_ctrl_d(self) -> None:
        self.proto.lineReceived(b"grep -c foo\n")
        self.proto.lineReceived(b"foobar\n")
        self.proto.lineReceived(b"baz\n")
        self.proto.lineReceived(b"foo\n")
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"2\n" + PROMPT)

    @mock.patch.object(MatchBudget, "seconds", 0.01)
    def test_backtracking_pattern_stops_as_no_match(self) -> None:
        """The line does match; grep reports no match because the search ran
        out of time instead of blocking the reactor."""
        subject = b"a" * 22 + b"b"
        self.proto.lineReceived(b"echo " + subject + b" | grep '(a|a)*$'; echo $?\n")
        self.assertEqual(self.tr.value(), b"1\n" + PROMPT)


if __name__ == "__main__":
    unittest.main()
