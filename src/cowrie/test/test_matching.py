# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the time budget on regular expressions an attacker supplies.
# ABOUTME: A pattern that backtracks without end must stop and report no match.

from __future__ import annotations

import unittest
from unittest import mock

from twisted.logger import capturedLogs

from cowrie.shell import matching
from cowrie.shell.matching import MatchBudget

# Matching this pattern against this subject takes time exponential in the
# subject's length: seconds here, where any ordinary pattern takes microseconds.
BACKTRACKING_PATTERN = "(a|a)*$"
BACKTRACKING_SUBJECT = "a" * 22 + "b"


class MatchBudgetTests(unittest.TestCase):
    def test_search_returns_the_match(self) -> None:
        match = MatchBudget().compile("b+").search("abbc")
        assert match is not None
        self.assertEqual(match.group(), "bb")

    def test_search_returns_none_without_a_match(self) -> None:
        self.assertIsNone(MatchBudget().compile("z").search("abbc"))

    def test_bytes_patterns_match_bytes(self) -> None:
        match = MatchBudget().compile(b"b+").search(b"abbc")
        assert match is not None
        self.assertEqual(match.group(), b"bb")

    def test_flags_apply(self) -> None:
        pattern = MatchBudget().compile("B", matching.IGNORECASE)
        self.assertIsNotNone(pattern.search("abc"))

    def test_finditer_yields_every_match(self) -> None:
        matches = MatchBudget().compile("b").finditer("abcb")
        self.assertEqual([m.start() for m in matches], [1, 3])

    def test_split_splits_on_the_pattern(self) -> None:
        self.assertEqual(MatchBudget().compile("[,;]").split("a,b;c"), ["a", "b", "c"])

    def test_invalid_pattern_raises_error(self) -> None:
        with self.assertRaises(matching.error):
            MatchBudget().compile("(")


@mock.patch.object(MatchBudget, "seconds", 0.01)
class ExhaustedBudgetTests(unittest.TestCase):
    """The subject does match the pattern, so only a search that was stopped
    reports no match."""

    def test_backtracking_search_reports_no_match(self) -> None:
        pattern = MatchBudget().compile(BACKTRACKING_PATTERN)
        self.assertIsNone(pattern.search(BACKTRACKING_SUBJECT))

    def test_backtracking_bytes_search_reports_no_match(self) -> None:
        pattern = MatchBudget().compile(BACKTRACKING_PATTERN.encode())
        self.assertIsNone(pattern.search(BACKTRACKING_SUBJECT.encode()))

    def test_backtracking_finditer_yields_nothing(self) -> None:
        pattern = MatchBudget().compile(BACKTRACKING_PATTERN)
        self.assertEqual(list(pattern.finditer(BACKTRACKING_SUBJECT)), [])

    def test_backtracking_split_leaves_the_subject_whole(self) -> None:
        pattern = MatchBudget().compile(BACKTRACKING_PATTERN)
        self.assertEqual(pattern.split(BACKTRACKING_SUBJECT), [BACKTRACKING_SUBJECT])

    def test_spent_budget_stops_every_pattern_compiled_from_it(self) -> None:
        budget = MatchBudget()
        budget.compile(BACKTRACKING_PATTERN).search(BACKTRACKING_SUBJECT)
        self.assertIsNone(budget.compile("a").search("a"))

    def test_budgets_are_independent(self) -> None:
        MatchBudget().compile(BACKTRACKING_PATTERN).search(BACKTRACKING_SUBJECT)
        self.assertIsNotNone(MatchBudget().compile("a").search("a"))

    def test_running_out_is_logged_once_with_the_pattern(self) -> None:
        budget = MatchBudget()
        pattern = budget.compile(BACKTRACKING_PATTERN)
        with capturedLogs() as events:
            pattern.search(BACKTRACKING_SUBJECT)
            pattern.search(BACKTRACKING_SUBJECT)
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["pattern"], BACKTRACKING_PATTERN)


if __name__ == "__main__":
    unittest.main()
