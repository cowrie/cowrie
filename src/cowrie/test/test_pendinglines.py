# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the lines a shell keeps while a construct is still open:
# ABOUTME: when they need parsing, here-document bodies, and line counting.

from __future__ import annotations

import unittest

from cowrie.shell.bashparse import Incomplete
from cowrie.shell.pendinglines import PendingLines
from cowrie.shell.prescan import HereDoc
from cowrie.test.configoverride import override_option


def awaiting(delimiter: str) -> HereDoc:
    return HereDoc(body="", expand=True, delimiter=delimiter, lineno=1)


def open_with(*heredocs: HereDoc) -> Incomplete:
    return Incomplete(
        lineno=1,
        opener="heredoc" if heredocs else "",
        heredocs=list(heredocs),
    )


class PendingLinesTests(unittest.TestCase):
    def test_lines_outside_a_body_need_parsing(self) -> None:
        pending = PendingLines()
        self.assertTrue(pending.add("if true; then"))
        self.assertTrue(pending.add("echo hi"))
        self.assertEqual(pending.text(), "if true; then\necho hi\n")

    def test_plain_lines_are_stored_when_the_construct_accepts_them(self) -> None:
        pending = PendingLines()
        pending.add("if true; then")
        pending.await_incomplete(open_with(), plain_lines_ok=True)
        self.assertFalse(pending.add(":"))
        self.assertFalse(pending.add("echo one two"))
        self.assertFalse(pending.add("x=1 y=2"))
        self.assertFalse(pending.add("echo $x $HOME/file"))
        self.assertEqual(
            pending.lines,
            ["if true; then", ":", "echo one two", "x=1 y=2", "echo $x $HOME/file"],
        )

    def test_plain_lines_are_parsed_when_the_construct_rejects_them(self) -> None:
        pending = PendingLines()
        pending.add("true &&")
        pending.await_incomplete(open_with(), plain_lines_ok=False)
        self.assertTrue(pending.add(":"))

    def test_a_line_that_can_close_or_change_the_construct_is_parsed(self) -> None:
        pending = PendingLines()
        pending.add("if true; then")
        pending.await_incomplete(open_with(), plain_lines_ok=True)
        for line in (
            "fi",
            "done",
            "esac",
            "then",
            "else",
            "do",
            "in",
            "function f",
            "echo 'x'",
            'echo "x"',
            "echo $(x)",
            "echo `x`",
            "echo ${x}",
            "echo $((1+2))",
            "echo a | b",
            "echo a; b",
            "echo a && b",
            "echo x > f",
            "echo x <<E",
            "echo a\\",
            "# comment",
            "{ echo x; }",
            "f() {",
        ):
            with self.subTest(line=line):
                self.assertTrue(pending.add(line), line)
        self.assertEqual(len(pending.lines), 1 + 23)

    def test_a_complete_command_is_stored_when_the_construct_accepts_it(self) -> None:
        pending = PendingLines(complete_line=lambda line: line != "fi")
        pending.add("if true; then")
        pending.await_incomplete(
            open_with(), plain_lines_ok=True, complete_lines_ok=True
        )
        self.assertFalse(pending.add('echo "one two" | tr a-z A-Z > out'))
        self.assertFalse(pending.add("x=1; echo $x"))
        self.assertTrue(pending.add("fi"))
        self.assertEqual(
            pending.lines,
            [
                "if true; then",
                'echo "one two" | tr a-z A-Z > out',
                "x=1; echo $x",
                "fi",
            ],
        )

    def test_a_complete_command_is_parsed_when_the_construct_rejects_it(self) -> None:
        pending = PendingLines(complete_line=lambda line: True)
        pending.add("if true; then")
        pending.await_incomplete(open_with(), plain_lines_ok=True)
        self.assertTrue(pending.add('echo "one"'))
        rejected = PendingLines(complete_line=lambda line: False)
        rejected.add("if true; then")
        rejected.await_incomplete(
            open_with(), plain_lines_ok=True, complete_lines_ok=True
        )
        self.assertTrue(rejected.add('echo "one"'))

    def test_a_waited_body_disables_complete_commands(self) -> None:
        pending = PendingLines(complete_line=lambda line: True)
        pending.add("cat <<EOF")
        pending.await_incomplete(
            open_with(awaiting("EOF")), plain_lines_ok=True, complete_lines_ok=True
        )
        self.assertFalse(pending.plain_lines_ok)
        self.assertFalse(pending.complete_lines_ok)

    def test_a_plain_word_that_is_part_of_a_longer_word_is_stored(self) -> None:
        pending = PendingLines()
        pending.add("if true; then")
        pending.await_incomplete(open_with(), plain_lines_ok=True)
        self.assertFalse(pending.add("echo final donex esacx"))

    def test_a_repeated_heredoc_delimiter_is_still_parsed(self) -> None:
        pending = PendingLines()
        pending.add("cat <<EOF")
        pending.await_incomplete(open_with(awaiting("EOF")), plain_lines_ok=True)
        self.assertFalse(pending.add("body"))
        self.assertTrue(pending.add("EOF"))

    def test_discard_forgets_plain_line_state(self) -> None:
        pending = PendingLines(complete_line=lambda line: True)
        pending.add("if true; then")
        pending.await_incomplete(
            open_with(), plain_lines_ok=True, complete_lines_ok=True
        )
        self.assertFalse(pending.add(":"))
        pending.discard()
        self.assertTrue(pending.add(":"))
        self.assertTrue(pending.add('echo "one"'))

    def test_body_lines_are_stored_without_parsing(self) -> None:
        pending = PendingLines()
        pending.add("cat <<EOF")
        pending.await_incomplete(open_with(awaiting("EOF")), plain_lines_ok=False)
        self.assertFalse(pending.add("body"))
        self.assertTrue(pending.add("EOF"))
        self.assertEqual(pending.text(), "cat <<EOF\nbody\nEOF\n")

    def test_each_awaited_delimiter_ends_its_own_body(self) -> None:
        pending = PendingLines()
        pending.add("cat <<A <<B")
        pending.await_incomplete(
            open_with(awaiting("A"), awaiting("B")), plain_lines_ok=False
        )
        self.assertFalse(pending.add("A"))
        self.assertTrue(pending.add("B"))

    def test_body_lines_past_the_limit_are_dropped(self) -> None:
        override_option(self, "shell", "max_heredoc_size", "10")
        pending = PendingLines()
        pending.add("cat <<EOF")
        pending.await_incomplete(open_with(awaiting("EOF")), plain_lines_ok=False)
        for line in ("1234", "5678", "dropped"):
            self.assertFalse(pending.add(line))
        self.assertEqual(pending.lines, ["cat <<EOF", "1234", "5678"])
        self.assertEqual(pending.heredoc_dropped, 1)

    def test_discard_counts_dropped_lines_as_consumed(self) -> None:
        override_option(self, "shell", "max_heredoc_size", "5")
        pending = PendingLines()
        pending.add("cat <<EOF")
        pending.await_incomplete(open_with(awaiting("EOF")), plain_lines_ok=False)
        pending.add("1234")
        pending.add("dropped")
        pending.add("EOF")
        pending.discard()
        self.assertFalse(pending)
        self.assertEqual(pending.first_line, 5)
        self.assertEqual(pending.heredoc_wait, [])


if __name__ == "__main__":
    unittest.main()
