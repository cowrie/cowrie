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
from cowrie.test.test_error_prefix import run_exec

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

    def test_pattern_nested_too_deeply_raises_error(self) -> None:
        with self.assertRaises(matching.error):
            MatchBudget().compile("(" * 2000 + "a" + ")" * 2000)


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


class PatternSizeTests(unittest.TestCase):
    """A counted repeat such as ``a{1000}`` is laid out once for every
    repetition when the pattern is compiled, so nested counts multiply into
    memory. The patterns here are over the limit but small enough to compile
    without harm if the limit is ever lost."""

    def test_nested_counted_repeats_are_refused(self) -> None:
        with self.assertRaises(matching.error):
            MatchBudget().compile("((a{100}){100}){10}")

    def test_bytes_patterns_are_refused_too(self) -> None:
        with self.assertRaises(matching.error):
            MatchBudget().compile(b"((a{100}){100}){10}")

    def test_one_large_count_is_refused(self) -> None:
        with self.assertRaises(matching.error):
            MatchBudget().compile("a{1000}")

    def test_counts_written_with_spaces_in_verbose_mode_are_refused(self) -> None:
        with self.assertRaises(matching.error):
            MatchBudget().compile("(?x)(a{3 00}){3 00}")

    def test_a_repeated_character_class_counts_its_members(self) -> None:
        with self.assertRaises(matching.error):
            MatchBudget().compile("[a-fh-ln-rt-wyz0-9_.,;:-]{200}")

    def test_ordinary_counted_repeats_compile(self) -> None:
        for pattern, subject in (
            (r"[0-9]{1,3}(\.[0-9]{1,3}){3}", "10.0.0.1"),
            ("^[a-f0-9]{64}$", "0" * 64),
            ("a{100}", "a" * 100),
            (".{400}", "-" * 400),
            ("(ab){0,100000}c", "ababc"),
            ("x.{0,5000}y", "x--y"),
        ):
            with self.subTest(pattern=pattern):
                self.assertIsNotNone(MatchBudget().compile(pattern).search(subject))

    def test_a_long_pattern_without_counted_repeats_compiles(self) -> None:
        """Only what a counted repeat copies counts. A dropper looks for its
        own SSH key with a pattern of many hundreds of characters."""
        key = "ssh-rsa " + "A" * 716 + " user@host"
        for pattern in (key + "|" + key, "x" * 5000, "(a|b)*" * 500):
            with self.subTest(pattern=pattern[:20]):
                MatchBudget().compile(pattern)

    def test_a_pattern_too_long_is_refused_unread(self) -> None:
        """Compiling takes memory for every character of a pattern, and sed
        and awk read patterns of any length from a file."""
        with mock.patch.object(matching, "_size", wraps=matching._size) as size:
            with self.assertRaises(matching.error):
                MatchBudget().compile("x" * 100_000)
            size.assert_not_called()

    @mock.patch.object(MatchBudget, "characters", 100)
    def test_the_patterns_of_one_command_share_the_length_limit(self) -> None:
        budget = MatchBudget()
        budget.compile("a" * 60)
        with self.assertRaises(matching.error):
            budget.compile("b" * 60)

    def test_a_refused_pattern_is_judged_once(self) -> None:
        """awk asks for its pattern again on every line of input."""
        for pattern in ("(a{100}){100}", "(unclosed"):
            with (
                self.subTest(pattern=pattern),
                mock.patch.object(matching, "_size", wraps=matching._size) as size,
            ):
                budget = MatchBudget()
                for _ in range(3):
                    with self.assertRaises(matching.error):
                        budget.compile(pattern)
                self.assertEqual(size.call_count, 1)

    @mock.patch.object(MatchBudget, "copies", 100)
    def test_the_patterns_of_one_command_share_the_limit(self) -> None:
        budget = MatchBudget()
        budget.compile("a{30}")
        with self.assertRaises(matching.error):
            budget.compile("b{30}")

    @mock.patch.object(MatchBudget, "copies", 100)
    def test_compiling_a_pattern_again_costs_nothing(self) -> None:
        budget = MatchBudget()
        for _ in range(10):
            self.assertIsNotNone(budget.compile("a{30}").search("a" * 30))

    @mock.patch.object(MatchBudget, "copies", 100)
    def test_budgets_have_their_own_limit(self) -> None:
        MatchBudget().compile("a{30}")
        MatchBudget().compile("b{30}")

    def test_a_compiled_pattern_does_not_outlive_its_command(self) -> None:
        """A pattern kept in a cache shared by all commands would hold its
        memory after the command that compiled it has ended."""
        first = MatchBudget().compile("a{100}")
        second = MatchBudget().compile("a{100}")
        self.assertIsNot(first.compiled, second.compiled)


class OversizedPatternCommandTests(unittest.TestCase):
    """Each command that takes a pattern from the attacker refuses one that
    is too big and hands the shell back. The pattern is the one from the
    report: compiled in full it takes gigabytes."""

    PATTERN = b"((a{1000}){1000}){10}"

    def test_commands_refuse_the_pattern_and_finish(self) -> None:
        for line, expected in (
            (
                b"echo a | grep -E '%s'; echo rc=$?",
                b"grep: Invalid regular expression\nrc=2\n",
            ),
            (
                b"echo a | sed -E 's/%s/x/'; echo rc=$?",
                b"sed: -e expression #1, char 26: Invalid regex: "
                b"Regular expression too big\nrc=1\n",
            ),
            (b"echo a | awk '/%s/'; echo rc=$?", b"rc=0\n"),
            (
                b"pgrep '%s'; echo rc=$?",
                b"pgrep: regex error: Invalid regular expression\nrc=2\n",
            ),
        ):
            with self.subTest(line=line):
                self.assertEqual(run_exec(line % self.PATTERN), expected)


if __name__ == "__main__":
    unittest.main()
