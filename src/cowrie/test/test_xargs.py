# SPDX-FileCopyrightText: 2026 RLalithSeeker
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for xargs: how it splits its input into command lines, the
# ABOUTME: commands it runs, and its exit status.

from __future__ import annotations

from cowrie.test.reactorpump import pump
from cowrie.test.shell_session import PROMPT, ShellSessionTestCase

TRY = b"Try 'xargs --help' for more information.\n"


class XargsTests(ShellSessionTestCase):
    def check(self, cases: dict[str, bytes]) -> None:
        for line, expected in cases.items():
            with self.subTest(line):
                self.assertEqual(self._run(line), expected)

    def test_splits_the_input(self) -> None:
        self.check(
            {
                "echo a b c | xargs": b"a b c\n",
                "echo a b c | xargs echo x": b"x a b c\n",
                "echo a b c | xargs -n 2 echo x": b"x a b\nx c\n",
                "printf 'a b\\n\\nc\\nd\\n' | xargs -L2 echo x": b"x a b c\nx d\n",
                "printf 'a b\\0c\\0' | xargs -0 -n1": b"a b\nc\n",
                "printf 'a,b c' | xargs -d, -n1": b"a\nb c\n",
                "printf 'a b\\nc\\n' | xargs -d '\\n' -n1": b"a b\nc\n",
                "echo '\"a b\" c\\ d' | xargs -n1": b"a b\nc d\n",
            }
        )

    def test_a_blank_at_the_end_continues_the_line(self) -> None:
        self.check(
            {
                "printf 'a \\nb\\nc\\n' | xargs -L1 echo x": b"x a b\nx c\n",
                "printf 'a\\t\\nb\\nc\\n' | xargs -L1 echo x": b"x a b\nx c\n",
                "printf 'a \\nb \\nc\\nd\\n' | xargs -L1 echo x": b"x a b c\nx d\n",
                "printf 'a \\nb\\nc\\nd\\n' | xargs -L2 echo x": b"x a b c\nx d\n",
                "printf 'a \\n\\nb\\n' | xargs -L1 echo x": b"x a b\n",
                "printf 'a \\n \\nb\\nc\\n' | xargs -L1 echo x": b"x a b\nx c\n",
                "printf ' \\na\\nb\\n' | xargs -L1 echo x": b"x a\nx b\n",
                "printf 'a \\n' | xargs -L1 echo x": b"x a\n",
                "printf '\"a \"\\nb\\n' | xargs -L1 echo x": b"x a \nx b\n",
                "printf 'a\\\\ \\nb\\n' | xargs -L1 echo x": b"x a  b\n",
                "printf 'a \\nb\\n' | xargs -I{} echo x{}.": b"xa .\nxb.\n",
            }
        )

    def test_replaces_a_string(self) -> None:
        self.check(
            {
                "printf 'a b\\n  c\\n\\n' | xargs -I{} echo [{}] {}": (
                    b"[a b] a b\n[c] c\n"
                ),
                "echo a b | xargs -I% -n 1 echo %": b"a b\n",
                "echo a b | xargs -I% sh -c 'echo %; echo z'": b"a b\nz\n",
            }
        )

    def test_the_last_way_to_split_counts(self) -> None:
        self.check(
            {
                "echo a b | xargs -n1 -I{} echo {}": (
                    b"xargs: warning: options --max-args and --replace/-I/-i are"
                    b" mutually exclusive, ignoring previous --max-args value\n"
                    b"a b\n"
                ),
                "echo a b | xargs -L1 -n1": (
                    b"xargs: warning: options --max-lines and --max-args/-n are"
                    b" mutually exclusive, ignoring previous --max-lines value\n"
                    b"a\nb\n"
                ),
            }
        )

    def test_empty_input(self) -> None:
        self.check(
            {
                "printf '' | xargs echo x": b"x\n",
                "printf '' | xargs -r echo x; echo $?": b"0\n",
            }
        )

    def test_files_and_redirections(self) -> None:
        self._run("echo hi > /tmp/f")
        self.check(
            {
                "echo /tmp/f | xargs cat": b"hi\n",
                "xargs -a /tmp/f echo x": b"x hi\n",
                "echo a b | xargs -n1 | tr a-z A-Z": b"A\nB\n",
                "echo a b | xargs -n1 > /tmp/o; cat /tmp/o": b"a\nb\n",
                "echo /tmp/f | xargs rm; cat /tmp/f": (
                    b"cat: /tmp/f: No such file or directory\n"
                ),
            }
        )

    def test_verbose(self) -> None:
        self.check({"echo a b | xargs -t echo x": b"echo x a b\nx a b\n"})

    def test_exit_status(self) -> None:
        self.check(
            {
                "echo a | xargs true; echo $?": b"0\n",
                "printf '1\\n0\\n' | xargs -I@ sh -c 'exit @'; echo $?": b"123\n",
                "printf '255\\n0\\n' | xargs -I@ sh -c 'exit @'; echo $?": (
                    b"xargs: sh: exited with status 255; aborting\n124\n"
                ),
                "echo a | xargs nosuchcmd; echo $?": (
                    b"xargs: nosuchcmd: No such file or directory\n127\n"
                ),
            }
        )

    def test_errors(self) -> None:
        self.check(
            {
                "echo a | xargs --foo; echo $?": (
                    b"xargs: unrecognized option '--foo'\n" + TRY + b"1\n"
                ),
                "echo a | xargs -n0; echo $?": (
                    b"xargs: value 0 for -n option should be >= 1\n" + TRY + b"1\n"
                ),
                "echo a | xargs -nx; echo $?": (
                    b'xargs: invalid number "x" for -n option\n' + TRY + b"1\n"
                ),
                'echo "it\'s" | xargs; echo $?': (
                    b"xargs: unmatched single quote; by default quotes are special"
                    b" to xargs unless you use the -0 option\n1\n"
                ),
                "xargs -a /nofile; echo $?": (
                    b"xargs: Cannot open input file '/nofile':"
                    b" No such file or directory\n1\n"
                ),
            }
        )

    def test_typed_input_is_read_until_end_of_file(self) -> None:
        self._run("xargs echo x")
        self.proto.lineReceived(b"a")
        self.proto.lineReceived(b"b")
        self.tr.clear()
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"x a b\n" + PROMPT)

    def test_many_command_lines(self) -> None:
        """Each command ends before the next starts, without deeper recursion."""
        self._run("echo 'a a a a a a a a a a a a a a a a a a a a' > /tmp/f")
        for _ in range(6):
            self._run("cat /tmp/f /tmp/f > /tmp/g; mv /tmp/g /tmp/f")
        self.assertEqual(self._run("xargs -a /tmp/f -n1 echo"), b"a\n" * 1280)

    def test_waits_for_a_command_that_takes_time(self) -> None:
        self.assertEqual(
            self._run("echo 0 0 | xargs -t -n1 sleep; echo $?"), b"sleep 0\n"
        )
        self.assertTrue(pump(lambda: self.tr.value().endswith(PROMPT)))
        self.assertEqual(self.tr.value(), b"sleep 0\nsleep 0\n0\n" + PROMPT)

    def test_ctrl_c_also_ends_xargs(self) -> None:
        self._run("echo 100 100 | xargs -n1 sleep; echo $?")
        self.tr.clear()
        self.proto.handle_CTRL_C()
        self.assertEqual(self.tr.value(), b"^C\n130\n" + PROMPT)
