# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Linear pre-scan of shell input that cuts out here-document bodies
# ABOUTME: and tells whether a quote, substitution or heredoc is still open.

"""
A single pass over shell input, run before the Lark grammar in
``bashparse``, for the two things a context-free grammar cannot do well:

* Here-documents. The body of ``cat <<EOF`` is whatever follows the next
  newline up to a line holding the delimiter, which depends on an earlier
  word (issue #40597 is why the grammar keeps every construct unambiguous).
  The scanner lifts each body out into a :class:`HereDoc`, together with its
  lines, and records the cuts so a span of the stripped text can be mapped
  back onto the original, and the lines removed so a line of the stripped
  text can be mapped back onto its line number in the original.
* Incomplete input. A shell reading line by line must know whether the text
  so far still has an open quote, ``$(``, ``${``, backtick, a trailing
  backslash or an unfinished heredoc body before it asks the grammar, which
  cannot tell an unterminated quote from any other error.

The scanner mirrors the grammar's lexing of quotes and escapes exactly (see
the cross-references in the code): where the two disagree, a line could be
"complete" for one and not the other.
"""

from __future__ import annotations

import re
import sys
from dataclasses import dataclass, field

# Frames of the context stack, named by the character that closes each
# (a subshell and a command substitution both close at ")", but bash
# reports an unfinished one differently, so they are kept apart).
_SQ = "'"
_DQ = '"'
_BQ = "`"
_PAREN = "("
_CMDSUB = ")"
_BRACE = "}"

# Characters a here-document delimiter word ends at (unless quoted).
_DELIMITER_END = " \t\r\n;|&<>()"
# After one of these a "#" starts a comment and a digit run can be an fd.
_WORD_BREAK = " \t\r\n;|&<>()"


def _balanced(depth: int) -> str:
    """A regex for text whose parentheses balance, nested up to ``depth``."""
    group = r"\((?:[^()])*\)"
    for _ in range(depth - 1):
        group = r"\((?:[^()]|" + group + r")*\)"
    return r"(?:[^()]|" + group + r")*"


# The text between "$((" and "))": balanced parentheses up to three deep,
# which also holds a nested $((...)) or $(...). The grammar builds its ARITH
# terminal from this same pattern, so the two agree on which "$((" is
# arithmetic.
ARITH_BODY = _balanced(3)
_ARITH = re.compile(r"\$\(\(" + ARITH_BODY + r"\)\)")


@dataclass
class HereDoc:
    """A here-document attached to a command's redirection list.

    ``body`` is the raw text between the ``<<WORD`` line and the delimiter
    line, each line ending in a newline, with leading tabs removed for
    ``<<-``. ``expand`` is True when the delimiter was unquoted, so the body
    undergoes parameter and command substitution when the command runs.
    ``delimiter`` is the word after quote removal and ``lineno`` the 1-based
    line of the ``<<`` operator, for the warning bash prints when
    ``terminated`` is False (EOF came before the delimiter). ``fd`` is the
    descriptor the operator names (``3<<EOF``), filled in by the parser.
    ``strip_tabs`` is True for ``<<-``, whose delimiter line may be indented
    with tabs; a shell reading the body line by line needs it to recognise
    the end of the body without scanning the whole text again.
    """

    body: str
    expand: bool
    delimiter: str
    lineno: int
    fd: int = 0
    terminated: bool = True
    strip_tabs: bool = False


@dataclass
class ScanResult:
    """What :func:`scan` found.

    ``stripped`` is the input with every heredoc body and delimiter line
    removed, newlines included (a run of blank lines costs the grammar as
    much as the same number of characters of text, and a body can be
    large); ``heredocs`` maps the position of each ``<<`` in it to its
    body; ``cuts`` lists ``(stripped_pos, removed)``: ``removed`` characters
    of the original were dropped just before ``stripped_pos``;
    ``line_gaps`` lists ``(stripped_line, removed)``: from ``stripped_line``
    (1-based) on, ``removed`` lines of the original have been dropped before
    that line, so its line in the original is ``stripped_line + removed``
    (the last entry whose ``stripped_line`` is not past it applies).
    ``incomplete`` is None, or what the input still needs: the closer of an
    open ``"``, ``'``, ````` (reported as that character), ``$(`` (``)``) or
    ``${`` (``}``); ``(`` for an open subshell, which bash reports like an
    unfinished compound command; ``\\`` for a trailing backslash; or
    ``heredoc`` for a body without its delimiter. ``incomplete_line`` is
    where bash reports it: the opener's line for quotes, backticks and
    ``${``, the last line for the others. ``open_from`` is where the line
    that the outermost open quote, backtick, ``$(``, ``${`` or ``(`` is on
    starts, with backslash-newlines joining lines and here-document bodies
    belonging to the line before them: the text before it ends at a line
    break. ``truncated`` is set when the bodies together ran past the size
    cap and lines were lost. ``open_bodies``
    lists the here-documents whose body started and ran to the end of the
    input: the lines that come next belong to them, whatever else is still
    open around them (a ``$(`` or a ``(``). ``too_long`` is set when the
    stripped text is longer than the ``max_kept`` given to :func:`scan`; the
    other fields are then empty.
    """

    stripped: str
    heredocs: dict[int, HereDoc] = field(default_factory=dict)
    cuts: list[tuple[int, int]] = field(default_factory=list)
    line_gaps: list[tuple[int, int]] = field(default_factory=list)
    open_bodies: list[HereDoc] = field(default_factory=list)
    too_long: bool = False
    incomplete: str | None = None
    incomplete_line: int = 0
    open_from: int = 0
    truncated: bool = False


@dataclass
class _Pending:
    """A ``<<`` seen on the current line, whose body starts after it."""

    pos: int  # of "<<" in the stripped text
    delimiter: str
    expand: bool
    strip_tabs: bool
    lineno: int


class _KeptTooLong(Exception):
    """The text left after lifting out the bodies passed ``max_kept``."""


class _Scanner:
    def __init__(
        self, text: str, max_heredoc: int, max_kept: int = sys.maxsize
    ) -> None:
        self.text = text
        self.max_heredoc = max_heredoc
        self.max_kept = max_kept
        self.n = len(text)
        self.i = 0
        self.line = 1
        self.stack: list[tuple[str, int]] = []  # (closer, line opened on)
        self.pending: list[_Pending] = []
        self.heredocs: dict[int, HereDoc] = {}
        self.cuts: list[tuple[int, int]] = []
        self.line_gaps: list[tuple[int, int]] = []
        self.open_bodies: list[HereDoc] = []
        self.lines_removed = 0  # lines of bodies and delimiters cut so far
        self.pieces: list[str] = []  # the stripped text, in order
        self.kept_from = 0  # start of the original text not yet copied out
        self.removed = 0  # characters cut so far: stripped pos = pos - removed
        self.body_size = 0  # characters kept of all bodies so far
        self.word_start = True
        # Where the current line starts, past any here-document bodies; kept
        # only at the top level, so it stays at the line an open frame is on.
        self.line_start = 0
        self.trailing_backslash = False
        self.truncated = False

    def run(self) -> ScanResult:
        text, n = self.text, self.n
        # Most scans have no limit; they skip the check.
        limited = self.max_kept < n
        while self.i < n:
            if limited and self.i - self.removed > self.max_kept:
                raise _KeptTooLong
            frame = self.stack[-1][0] if self.stack else None
            if frame == _DQ:
                self._in_double_quotes()
            elif frame in (_SQ, _BQ, _BRACE):
                self._in_literal()
            else:
                self._in_command()
        self.pieces.append(text[self.kept_from :])
        # A "<<WORD" with no newline after it yet: its body is still to come.
        # The next line starts it, unless the input ends inside a quote,
        # backtick or ${, where the newline belongs to that instead.
        in_command = not self.stack or self.stack[-1][0] in (_PAREN, _CMDSUB)
        for spec in self.pending:
            heredoc = HereDoc(
                body="",
                expand=spec.expand,
                delimiter=spec.delimiter,
                lineno=spec.lineno,
                terminated=False,
                strip_tabs=spec.strip_tabs,
            )
            self.heredocs[spec.pos] = heredoc
            if in_command:
                self.open_bodies.append(heredoc)
        self.pending.clear()

        incomplete: str | None = None
        incomplete_line = 0
        if self.stack:
            closer, opened = self.stack[-1]
            incomplete = closer
            if closer == _CMDSUB:
                # bash names the line it hit EOF on, which is one past the
                # last unless that already ended in a newline.
                incomplete_line = self.line + (0 if text.endswith("\n") else 1)
            elif closer == _PAREN:
                incomplete_line = self.line
            else:
                incomplete_line = opened
        elif any(not h.terminated for h in self.heredocs.values()):
            incomplete = "heredoc"
            incomplete_line = self.line
        elif self.trailing_backslash:
            incomplete = "\\"
            incomplete_line = self.line
        return ScanResult(
            stripped="".join(self.pieces),
            heredocs=self.heredocs,
            cuts=self.cuts,
            line_gaps=self.line_gaps,
            open_bodies=self.open_bodies,
            incomplete=incomplete,
            incomplete_line=incomplete_line,
            open_from=self.line_start if self.stack else 0,
            truncated=self.truncated,
        )

    # -- one character in each context ---------------------------------

    def _newline(self) -> None:
        """Past a newline: count it and, with heredocs pending on the line
        just ended, lift their bodies out of the lines that follow."""
        self.line += 1
        self.i += 1
        self.word_start = True
        if self.pending:
            self._collect_bodies()

    def _arithmetic(self) -> bool:
        """At a ``$((``: step over the whole expansion when a ``))`` closes
        it. The body is an arithmetic expression, so a ``<<`` in it is a left
        shift and not the here-document operator. A ``$((`` that no ``))``
        closes, such as ``$((echo a); (echo b))``, is a substitution of a
        subshell and is left to the caller. Grammar: ARITH, which CMDSUB_OPEN
        excludes by the same rule."""
        match = _ARITH.match(self.text, self.i)
        if match is None:
            return False
        self.line += match.group().count("\n")
        self.i = match.end()
        return True

    def _in_literal(self) -> None:
        """Inside single quotes, backticks or ``${...}``: only the closer
        ends the frame. Grammar: SQ: /'[^']*'/, BQ_LITERAL: /[^`]+/ and
        dollar_brace: "${" BRACE_NAME "}" -- nothing in them is escaped."""
        c = self.text[self.i]
        if c == self.stack[-1][0]:
            self.stack.pop()
        elif c == "\n":
            # Inside a word: the command line has not ended, so no
            # here-document body starts here.
            self.line += 1
        self.i += 1

    def _in_double_quotes(self) -> None:
        # Grammar: dq / DQ_ESC -- a backslash escapes only $ ` " \.
        text, c = self.text, self.text[self.i]
        if c == "\\":
            self.i += 2 if text[self.i + 1 : self.i + 2] in ("$", "`", '"', "\\") else 1
            return
        if c == "$" and text.startswith("$(", self.i):
            if text.startswith("$((", self.i) and self._arithmetic():
                return
            self.stack.append((_CMDSUB, self.line))
            self.i += 2
            return
        if c == _BQ:
            self.stack.append((_BQ, self.line))
        elif c == _DQ:
            self.stack.pop()
        elif c == "\n":
            self.line += 1
        self.i += 1

    def _in_command(self) -> None:
        """Unquoted text at the top level or inside ``(...)`` / ``$(...)``."""
        text, i, n = self.text, self.i, self.n
        c = text[i]
        if c == "\\":
            # Grammar: ESC: /\\./ and the \<newline> continuation in _WS. One
            # escaping the input's last newline continues onto a line not yet
            # read; a bare backslash at the very end the grammar rejects.
            if i + 1 >= n:
                self.i = n
                return
            if text[i + 1] == "\n":
                skip = 2
            elif text[i + 1] == "\r" and text[i + 2 : i + 3] == "\n":
                skip = 3
            else:
                self.i += 2
                self.word_start = False
                return
            self.line += 1
            self.i += skip
            self.word_start = True
            if self.i >= n:
                self.trailing_backslash = True
            return
        if c == "\n":
            self._newline()
            if not self.stack:
                self.line_start = self.i
            return
        if c == "#" and self.word_start:
            # Grammar: _COMMENT / HASH_LITERAL -- a comment only at a word start.
            end = text.find("\n", i)
            self.i = n if end == -1 else end
            return
        if c == "<" and text.startswith("<<", i):
            if text.startswith("<<<", i):
                # A here-string: its word is ordinary.
                self.i += 3
                self.word_start = True
                return
            self._heredoc_operator()
            return
        if c == _SQ or c == _DQ or c == _BQ:
            self.stack.append((c, self.line))
            self.word_start = False
        elif c == "$" and text.startswith("$(", i):
            if text.startswith("$((", i) and self._arithmetic():
                self.word_start = False
                return
            self.stack.append((_CMDSUB, self.line))
            self.i += 2
            self.word_start = False
            return
        elif c == "$" and text.startswith("${", i):
            self.stack.append((_BRACE, self.line))
            self.i += 2
            self.word_start = False
            return
        elif c == "(":
            self.stack.append((_PAREN, self.line))
            self.word_start = True
        elif c == ")":
            # Closes a group; otherwise it is a case pattern's close, which
            # the grammar pairs for itself.
            if self.stack and self.stack[-1][0] in (_PAREN, _CMDSUB):
                self.stack.pop()
            self.word_start = True
        elif c in _WORD_BREAK:
            self.word_start = True
        else:
            self.word_start = False
        self.i += 1

    # -- here-documents ---------------------------------------------------

    def _heredoc_operator(self) -> None:
        """At ``<<``: read the operator and its delimiter word, and note that
        a body follows the current line. The delimiter word is read with the
        shell's quoting rules; any quoting in it turns off expansion."""
        text, n = self.text, self.n
        op_pos = self.i
        i = op_pos + 2
        strip_tabs = False
        if i < n and text[i] == "-":
            strip_tabs = True
            i += 1
        while i < n and text[i] in " \t":
            i += 1
        parts: list[str] = []
        quoted = False
        while i < n and text[i] not in _DELIMITER_END:
            c = text[i]
            if c == "\\":
                quoted = True
                parts.append(text[i + 1 : i + 2])
                i += 2
            elif c == _SQ:
                quoted = True
                end = text.find(_SQ, i + 1)
                if end == -1:
                    # An unterminated quote: let the quote scan report it.
                    self.stack.append((_SQ, self.line))
                    self.i = n
                    return
                parts.append(text[i + 1 : end])
                i = end + 1
            elif c == _DQ:
                quoted = True
                i += 1
                while i < n and text[i] != _DQ:
                    if text[i] == "\\" and text[i + 1 : i + 2] in ("$", "`", '"', "\\"):
                        i += 1
                    parts.append(text[i])
                    i += 1
                if i >= n:
                    self.stack.append((_DQ, self.line))
                    self.i = n
                    return
                i += 1
            else:
                parts.append(c)
                i += 1
        delimiter = "".join(parts)
        if delimiter or quoted:
            self.pending.append(
                _Pending(
                    pos=op_pos - self.removed,
                    delimiter=delimiter,
                    expand=not quoted,
                    strip_tabs=strip_tabs,
                    lineno=self.line,
                )
            )
        # With no word at all the grammar reports the syntax error.
        self.i = i
        self.word_start = True

    def _cut(self, start: int, end: int) -> None:
        """Drop ``text[start:end]`` from the stripped output."""
        if end <= start:
            return
        self.pieces.append(self.text[self.kept_from : start])
        self.kept_from = end
        self.cuts.append((start - self.removed, end - start))
        self.removed += end - start

    def _collect_bodies(self) -> None:
        """Read the body of each pending heredoc, in order, from the lines
        starting at the current position; each ends at the first line equal
        to its delimiter, or at the end of the input."""
        text, n = self.text, self.n
        for spec in self.pending:
            lines: list[str] = []
            terminated = False
            consumed = 0
            while self.i < n:
                start = self.i
                end = text.find("\n", start)
                has_newline = end != -1
                if not has_newline:
                    end = n
                line = text[start:end]
                ends = ends_body(line, spec.delimiter, spec.strip_tabs)
                if spec.strip_tabs:
                    line = line.lstrip("\t")
                # The line goes, newline and all; line_gaps keeps the count.
                self.i = end + 1 if has_newline else n
                self._cut(start, self.i)
                consumed += 1
                if has_newline:
                    self.line += 1
                if ends:
                    terminated = True
                    break
                if self.body_size + len(line) + 1 <= self.max_heredoc:
                    lines.append(line + "\n")
                    self.body_size += len(line) + 1
                else:
                    self.truncated = True
            if consumed:
                self.lines_removed += consumed
                self.line_gaps.append(
                    (self.line - self.lines_removed, self.lines_removed)
                )
            heredoc = HereDoc(
                body="".join(lines),
                expand=spec.expand,
                delimiter=spec.delimiter,
                lineno=spec.lineno,
                terminated=terminated,
                strip_tabs=spec.strip_tabs,
            )
            self.heredocs[spec.pos] = heredoc
            if not terminated:
                self.open_bodies.append(heredoc)
        self.pending.clear()


def ends_body(line: str, delimiter: str, strip_tabs: bool) -> bool:
    """Whether ``line`` (without its newline) ends a here-document body: it
    is the delimiter, after leading tabs for ``<<-`` (``strip_tabs``)."""
    return (line.lstrip("\t") if strip_tabs else line) == delimiter


def scan(text: str, *, max_heredoc: int, max_kept: int = sys.maxsize) -> ScanResult:
    """Scan ``text`` in one pass: lift out here-document bodies (together
    capped at ``max_heredoc`` characters) and report whether the input is still
    lexically open. See :class:`ScanResult`.

    With ``max_kept``, the scan stops as soon as the text left once the
    bodies are lifted out is longer than that, and the result says only
    ``too_long``: text outside a body costs far more to scan than a body
    does, and none of it past ``max_kept`` changes that answer."""
    try:
        scanned = _Scanner(text, max_heredoc, max_kept).run()
    except _KeptTooLong:
        return ScanResult(stripped="", too_long=True)
    scanned.too_long = len(scanned.stripped) > max_kept
    return scanned
