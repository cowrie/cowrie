# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the lines a shell keeps while a construct is still open:
# ABOUTME: when they need parsing, here-document bodies, and line counting.

from __future__ import annotations

import unittest

from cowrie.shell.pendinglines import PendingLines
from cowrie.shell.prescan import HereDoc
from cowrie.test.configoverride import override_option


def awaiting(delimiter: str) -> HereDoc:
    return HereDoc(body="", expand=True, delimiter=delimiter, lineno=1)


class PendingLinesTests(unittest.TestCase):
    def test_lines_outside_a_body_need_parsing(self) -> None:
        pending = PendingLines()
        self.assertTrue(pending.add("if true; then"))
        self.assertTrue(pending.add("echo hi"))
        self.assertEqual(pending.text(), "if true; then\necho hi\n")

    def test_body_lines_are_stored_without_parsing(self) -> None:
        pending = PendingLines()
        pending.add("cat <<EOF")
        pending.await_heredocs([awaiting("EOF")])
        self.assertFalse(pending.add("body"))
        self.assertTrue(pending.add("EOF"))
        self.assertEqual(pending.text(), "cat <<EOF\nbody\nEOF\n")

    def test_each_awaited_delimiter_ends_its_own_body(self) -> None:
        pending = PendingLines()
        pending.add("cat <<A <<B")
        pending.await_heredocs([awaiting("A"), awaiting("B")])
        self.assertFalse(pending.add("A"))
        self.assertTrue(pending.add("B"))

    def test_body_lines_past_the_limit_are_dropped(self) -> None:
        override_option(self, "shell", "max_heredoc_size", "10")
        pending = PendingLines()
        pending.add("cat <<EOF")
        pending.await_heredocs([awaiting("EOF")])
        for line in ("1234", "5678", "dropped"):
            self.assertFalse(pending.add(line))
        self.assertEqual(pending.lines, ["cat <<EOF", "1234", "5678"])
        self.assertEqual(pending.heredoc_dropped, 1)

    def test_discard_counts_dropped_lines_as_consumed(self) -> None:
        override_option(self, "shell", "max_heredoc_size", "5")
        pending = PendingLines()
        pending.add("cat <<EOF")
        pending.await_heredocs([awaiting("EOF")])
        pending.add("1234")
        pending.add("dropped")
        pending.add("EOF")
        pending.discard()
        self.assertFalse(pending)
        self.assertEqual(pending.first_line, 5)
        self.assertEqual(pending.heredoc_wait, [])


if __name__ == "__main__":
    unittest.main()
