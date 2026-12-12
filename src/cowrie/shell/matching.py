# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Matches regular expressions an attacker supplies under a time budget.
# ABOUTME: A pattern that backtracks without end reports no match instead of blocking the reactor.

"""
Commands such as grep, sed and awk match patterns the attacker wrote against
text the attacker chose. A backtracking matcher can take time exponential in
the length of that text, and matching runs in the reactor thread, where it
holds up every session. A command therefore draws all its matching from one
``MatchBudget``; once the budget is spent, every further match reports that
nothing matched.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, AnyStr, Generic, TypeVar

import regex
from twisted.logger import Logger

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

IGNORECASE = regex.IGNORECASE
MULTILINE = regex.MULTILINE
Match = regex.Match
error = regex.error
escape = regex.escape

T = TypeVar("T")


class MatchBudget:
    """The time one command may spend matching regular expressions. Only
    time spent matching counts, so a command may wait on its input for as
    long as it likes."""

    seconds: float = 0.1

    _log = Logger()

    def __init__(self) -> None:
        self.remaining = self.seconds

    def compile(self, pattern: AnyStr, flags: int = 0) -> Pattern[AnyStr]:
        """Compile ``pattern``; raises ``error`` if it is malformed."""
        return Pattern(regex.compile(pattern, flags), self)

    def spend(self, call: Callable[[float], T], pattern: object, unmatched: T) -> T:
        """Run ``call``, passing it the time that is left as its timeout,
        and charge the time it took. Returns ``unmatched`` if the budget is
        already spent or runs out during the call."""
        if self.remaining <= 0:
            return unmatched
        started = time.monotonic()
        try:
            return call(self.remaining)
        except TimeoutError:
            self.remaining = 0.0
            return unmatched
        finally:
            self.remaining -= time.monotonic() - started
            if self.remaining <= 0:
                self._log.warn(
                    "Regular expression {pattern!r} used up its matching time; "
                    "the command sees no further matches",
                    pattern=pattern,
                )


class Pattern(Generic[AnyStr]):
    """A compiled regular expression that matches within a MatchBudget."""

    def __init__(self, compiled: regex.Pattern[AnyStr], budget: MatchBudget) -> None:
        self.compiled: regex.Pattern[AnyStr] = compiled
        self.budget = budget

    def search(self, string: AnyStr) -> regex.Match[AnyStr] | None:
        return self.budget.spend(
            lambda timeout: self.compiled.search(string, timeout=timeout),
            self.compiled.pattern,
            None,
        )

    def finditer(self, string: AnyStr) -> Iterator[regex.Match[AnyStr]]:
        """Yield the matches in ``string`` in order, as far as the budget
        allows."""
        if self.budget.remaining <= 0:
            return
        matches = self.compiled.finditer(string, timeout=self.budget.remaining)
        while True:
            match = self.budget.spend(
                lambda timeout: next(matches, None), self.compiled.pattern, None
            )
            if match is None:
                return
            yield match

    def split(self, string: AnyStr) -> list[AnyStr]:
        return self.budget.spend(
            lambda timeout: self.compiled.split(string, timeout=timeout),
            self.compiled.pattern,
            [string],
        )
