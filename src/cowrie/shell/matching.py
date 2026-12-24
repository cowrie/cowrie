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

Compiling has a cost of its own: memory for every character of the pattern,
and more for a counted repeat. ``regex`` lays out the body of a repeat such
as ``a{1000}`` once for every repetition the pattern demands, so the counts
of nested repeats multiply. The budget therefore also limits the length of
the patterns a command compiles and what their repeats copy, and holds the
compiled patterns itself so that their memory goes when the command ends.
"""

from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, AnyStr, Generic, TypeVar

import regex
from regex import _regex_core
from twisted.logger import Logger

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

IGNORECASE = regex.IGNORECASE
MULTILINE = regex.MULTILINE
Match = regex.Match
error = regex.error
escape = regex.escape

T = TypeVar("T")

TOO_BIG = "Regular expression too big"

# The parser inside regex. Its type stubs do not describe it.
_parser: Any = _regex_core


def _copies(node: Any, repeated: bool = False) -> int:
    """The number of items the counted repeats in the parsed ``node`` make
    ``regex`` lay out. An item outside any such repeat costs nothing: there
    can be no more of those than the pattern is long."""
    count = max(getattr(node, "min_count", 1), 1)
    repeated = repeated or count > 1
    inner = int(repeated)
    for name, value in vars(node).items():
        if name == "_key":
            continue
        for child in value if isinstance(value, (list, tuple)) else (value,):
            if isinstance(child, _parser.RegexBase):
                inner += _copies(child, repeated)
    return inner * count


def _size(pattern: str | bytes, flags: int) -> int:
    """The number of items the counted repeats in ``pattern`` make ``regex``
    lay out to compile it. It is counted on the parse ``regex`` itself makes
    of the pattern, so that a count is read here exactly as it is read
    there."""
    while True:
        source = _parser.Source(pattern)
        info = _parser.Info(flags, source.char_type, {})
        source.ignore_space = bool(info.flags & regex.VERBOSE)
        source.use_unicode_space(bool(info.flags & regex.VERSION1))
        try:
            return _copies(_parser._parse_pattern(source, info))
        except _parser._UnscopedFlagSet:
            # An inline flag such as (?x) changes how the whole pattern reads.
            flags = info.global_flags


class MatchBudget:
    """What one command may spend on regular expressions: the time spent
    matching them, and the length and the size of the patterns it compiles.
    Only time spent matching counts, so a command may wait on its input for
    as long as it likes."""

    seconds: float = 0.1

    # The characters of all patterns together: what one command line can
    # hold. Compiling takes up to about a kilobyte of memory for each.
    characters: int = 16_384

    # The items counted repeats copy, as _size counts them. Compiling takes
    # up to about a kilobyte of memory for each.
    copies: int = 1_000

    _log = Logger()

    def __init__(self) -> None:
        self.remaining = self.seconds
        self.characters_left = self.characters
        self.copies_left = self.copies
        # What compiling each pattern came to: the result, or the error.
        self.patterns: dict[tuple[str | bytes, int], Any] = {}

    def compile(self, pattern: AnyStr, flags: int = 0) -> Pattern[AnyStr]:
        """Compile ``pattern``; raises ``error`` if it is malformed, or too
        big for what this budget has left. A pattern is judged once, however
        often it is asked for."""
        key = (pattern, flags)
        if key not in self.patterns:
            self.patterns[key] = self._compile(pattern, flags)
        compiled = self.patterns[key]
        if isinstance(compiled, error):
            raise compiled.with_traceback(None)
        return Pattern(compiled, self)

    def _compile(self, pattern: AnyStr, flags: int) -> Any:
        """The compiled ``pattern``, or the error that says why there is
        none."""
        self.characters_left -= len(pattern)
        if self.characters_left < 0:
            return error(TOO_BIG, pattern)
        try:
            self.copies_left -= _size(pattern, flags)
            if self.copies_left < 0:
                return error(TOO_BIG, pattern)
            return regex.compile(pattern, flags, cache_pattern=False)
        except error as malformed:
            return malformed
        except RecursionError:
            # The parser in regex calls itself for each level of nesting.
            return error(TOO_BIG, pattern)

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
