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
        # In a basic regular expression "(" is literal; an extended one
        # must close it, and grep names what is missing.
        self.proto.lineReceived(b"grep -E 'a(' /etc/passwd; echo $?\n")
        self.assertEqual(self.tr.value(), b"grep: Unmatched ( or \\(\n2\n" + PROMPT)

    def test_grep_invalid_pattern_stdin(self) -> None:
        """The stdin path must reject the pattern up front rather than
        waiting for a line to fail on."""
        self.proto.lineReceived(b"grep '['\n")
        self.assertEqual(
            self.tr.value(), b"grep: Invalid regular expression\n" + PROMPT
        )

    def test_grep_no_args_shows_usage(self) -> None:
        self.proto.lineReceived(b"grep; echo $?\n")
        self.assertEqual(
            self.tr.value(),
            b"Usage: grep [OPTION]... PATTERNS [FILE]...\n"
            b"Try 'grep --help' for more information.\n2\n" + PROMPT,
        )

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
        self.proto.lineReceived(b"echo " + subject + b" | grep -E '(a|a)*$'; echo $?\n")
        self.assertEqual(self.tr.value(), b"1\n" + PROMPT)

    # The behaviour below was checked against GNU grep.

    FILES = (
        b"printf 'alpha\\nbeta\\ngamma grep\\nalpha beta\\nAlpha\\n' > g1; "
        b"printf 'one\\ntwo\\nalpha\\n' > g2; "
        b"printf 'a+b\\na|b\\nab\\naab\\n(x)\\n{2}\\n*a\\n' > g3\n"
    )

    def grep_outputs(self, cases: dict[bytes, bytes]) -> None:
        self.proto.lineReceived(self.FILES)
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line + b"\n")
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_grep_output_options(self) -> None:
        self.grep_outputs(
            {
                b"grep -v alpha g1": b"beta\ngamma grep\nAlpha\n",
                b"grep -vc alpha g1": b"3\n",
                b"grep -n alpha g1": b"1:alpha\n4:alpha beta\n",
                b"grep -o al g1": b"al\nal\n",
                b"grep -bo a g3": b"0:a\n4:a\n8:a\n11:a\n12:a\n24:a\n",
                b"grep -w alp g1; echo $?": b"1\n",
                b"grep -x alpha g1": b"alpha\n",
                b"grep -in ALPHA g1": b"1:alpha\n4:alpha beta\n5:Alpha\n",
                b"grep alpha g1 g2": b"g1:alpha\ng1:alpha beta\ng2:alpha\n",
                b"grep -h alpha g1 g2": b"alpha\nalpha beta\nalpha\n",
                b"grep -H alpha g2": b"g2:alpha\n",
                b"grep -l alpha g1 g2": b"g1\ng2\n",
                b"grep -L beta g1 g2": b"g2\n",
                b"grep -c alpha g1 g2": b"g1:2\ng2:1\n",
                b"grep -e alpha -e two g1 g2": b"g1:alpha\ng1:alpha beta\ng2:two\ng2:alpha\n",
                b"grep -m1 alpha g1 g2": b"g1:alpha\ng2:alpha\n",
                b"grep alpha -n g2": b"3:alpha\n",
                b"grep -ov alpha g1; echo $?": b"0\n",
            }
        )

    def test_grep_v_grep(self) -> None:
        # How scripts drop grep's own line from a process list.
        self.proto.lineReceived(
            b"printf 'root 1 sshd\\nroot 2 grep miner\\nroot 3 miner\\n'"
            b" | grep miner | grep -v grep\n"
        )
        self.assertEqual(self.tr.value(), b"root 3 miner\n" + PROMPT)

    def test_grep_basic_extended_and_fixed_patterns(self) -> None:
        self.grep_outputs(
            {
                # In a basic regular expression |, +, ?, ( and { are literal
                # unless escaped.
                b"grep 'a|b' g3": b"a|b\n",
                b"grep 'a\\|b' g3": b"a+b\na|b\nab\naab\n*a\n",
                b"grep 'a+b' g3": b"a+b\n",
                b"grep 'a\\+b' g3": b"ab\naab\n",
                b"grep '(x)' g3": b"(x)\n",
                b"grep '\\(a\\)\\1' g3": b"aab\n",
                b"grep 'a\\{2\\}' g3": b"aab\n",
                b"grep '*a' g3": b"*a\n",
                b"grep -E 'a+b' g3": b"ab\naab\n",
                b"grep -E '\\(x\\)' g3": b"(x)\n",
                b"egrep 'a{2}' g3": b"aab\n",
                b"grep -F 'a|b' g3": b"a|b\n",
                b"fgrep -x 'a+b' g3": b"a+b\n",
                b"grep '[[:digit:]]' g3": b"{2}\n",
                b"grep '\\<be' g1": b"beta\nalpha beta\n",
                # An escape GNU gives no meaning stands for the character.
                b"grep '\\d' g3; echo $?": b"1\n",
            }
        )

    def test_grep_pattern_errors(self) -> None:
        self.grep_outputs(
            {
                b"grep 'a\\(' g3; echo $?": b"grep: Unmatched ( or \\(\n2\n",
                b"grep 'a\\)' g3; echo $?": b"grep: Unmatched ) or \\)\n2\n",
                b"grep 'a\\{1' g3; echo $?": b"grep: Unmatched \\{\n2\n",
                b"grep 'a\\{2,1\\}' g3; echo $?": b"grep: Invalid content of \\{\\}\n2\n",
                b"grep 'x\\' g3; echo $?": b"grep: Trailing backslash\n2\n",
                b"grep '[b-a]' g3; echo $?": b"grep: Invalid range end\n2\n",
                b"grep 'a[b' g3; echo $?": b"grep: Unmatched [, [^, [:, [., or [=\n2\n",
                b"grep '[[:foo:]]' g3; echo $?": b"grep: Invalid character class name\n2\n",
                b"grep '\\(a\\)\\2' g3; echo $?": b"grep: Invalid back reference\n2\n",
                b"grep '[:space:]' g3; echo $?": (
                    b"grep: character class syntax is [[:space:]], not [:space:]\n2\n"
                ),
                b"grep -E '*a' g3 -c": b"grep: warning: * at start of expression\n5\n",
                b"grep -E -F x g3; echo $?": b"grep: conflicting matchers specified\n2\n",
            }
        )

    def test_grep_option_errors(self) -> None:
        hint = b"Usage: grep [OPTION]... PATTERNS [FILE]...\nTry 'grep --help' for more information.\n"
        self.grep_outputs(
            {
                b"grep -k x g1; echo $?": b"grep: invalid option -- 'k'\n"
                + hint
                + b"2\n",
                b"grep --bogus x g1; echo $?": b"grep: unrecognized option '--bogus'\n"
                + hint
                + b"2\n",
                b"grep -e; echo $?": b"grep: option requires an argument -- 'e'\n"
                + hint
                + b"2\n",
                b"grep --count=1 a g3; echo $?": (
                    b"grep: option '--count' doesn't allow an argument\n"
                    + hint
                    + b"2\n"
                ),
                b"grep --co a g3; echo $?": (
                    b"grep: option '--co' is ambiguous; possibilities: '--context' "
                    b"'--color' '--colour' '--count'\n" + hint + b"2\n"
                ),
                b"grep --line-n alpha g2": b"3:alpha\n",
                b"grep --colour=auto alpha g2": b"alpha\n",
            }
        )

    def test_grep_context(self) -> None:
        self.proto.lineReceived(
            b"printf 'l1\\nl2\\nM\\nl4\\nl5\\nl6\\nM\\nl8\\nl9\\nl10\\nl11\\nM\\n' > ctx\n"
        )
        for line, expected in {
            b"grep -A1 M ctx": b"M\nl4\n--\nM\nl8\n--\nM\n",
            b"grep -B1 M ctx": b"l2\nM\n--\nl6\nM\n--\nl11\nM\n",
            b"grep -nC1 M ctx": b"2-l2\n3:M\n4-l4\n--\n6-l6\n7:M\n8-l8\n--\n11-l11\n12:M\n",
            b"grep -2 -c M ctx": b"3\n",
            # A context of zero lines still separates groups.
            b"grep -A0 M ctx": b"M\n--\nM\n--\nM\n",
            b"grep -C0 l ctx": b"l1\nl2\n--\nl4\nl5\nl6\n--\nl8\nl9\nl10\nl11\n",
        }.items():
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line + b"\n")
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_grep_files_and_directories(self) -> None:
        self.proto.lineReceived(
            b"mkdir -p d/sub; printf 'key=1\\nnone\\n' > d/a.conf; "
            b"printf 'other\\nkey=2\\n' > d/sub/b.conf; printf 'a\\000b\\n' > bin\n"
        )
        for line, expected in {
            b"grep key d; echo $?": b"grep: d: Is a directory\n2\n",
            b"grep -s key d nosuch; echo $?": b"2\n",
            b"grep -r key d": b"d/a.conf:key=1\nd/sub/b.conf:key=2\n",
            b"grep -rl key d": b"d/a.conf\nd/sub/b.conf\n",
            b"grep -r key d/a.conf": b"key=1\n",
            b"grep a bin; echo $?": b"grep: bin: binary file matches\n0\n",
            b"grep -c a bin": b"1\n",
            b"grep -I a bin; echo $?": b"1\n",
            # -q quiets the output, not the errors; a match still means success.
            b"grep -q key nosuch d/a.conf; echo $?": (
                b"grep: nosuch: No such file or directory\n0\n"
            ),
        }.items():
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line + b"\n")
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_grep_empty_input_has_no_lines(self) -> None:
        self.proto.lineReceived(b"printf '' > empty\n")
        for line, expected in {
            b"grep -v zzz empty; echo $?": b"1\n",
            b"grep -c '' empty; echo $?": b"0\n1\n",
            b"printf '' | grep -v zzz; echo $?": b"1\n",
            b"printf '' | grep -c ''; echo $?": b"0\n1\n",
            # One empty line is still a line.
            b"echo | grep -c ''; echo $?": b"1\n0\n",
        }.items():
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line + b"\n")
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_grep_stdin_line_numbers_and_name(self) -> None:
        self.proto.lineReceived(b"grep -nH foo\n")
        self.proto.lineReceived(b"bar\n")
        self.proto.lineReceived(b"foo\n")
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"(standard input):2:foo\n" + PROMPT)

    def test_grep_stdin_stops_reading_at_max_count(self) -> None:
        self.proto.lineReceived(b"grep -m1 foo; echo $?\n")
        self.proto.lineReceived(b"foo\n")
        self.assertEqual(self.tr.value(), b"foo\n0\n" + PROMPT)


if __name__ == "__main__":
    unittest.main()
