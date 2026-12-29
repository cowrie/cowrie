# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Holds the lines of a shell construct still being typed at the `> `
# ABOUTME: prompt, storing plain lines and here-document body lines without
# ABOUTME: reparsing them.

from __future__ import annotations

from typing import TYPE_CHECKING

from twisted.logger import Logger

from cowrie.shell.bashparse import max_heredoc_size, max_input_size
from cowrie.shell.prescan import ends_body

if TYPE_CHECKING:
    from collections.abc import Callable

    from cowrie.shell.bashparse import Incomplete
    from cowrie.shell.prescan import HereDoc

_PLAIN_CHARS = frozenset(
    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 \t/._-:,@%+=$"
)
_RESERVED_WORDS = frozenset(
    {
        "!",
        "[[",
        "]]",
        "{",
        "}",
        "case",
        "coproc",
        "do",
        "done",
        "elif",
        "else",
        "esac",
        "fi",
        "for",
        "function",
        "if",
        "in",
        "select",
        "then",
        "time",
        "until",
        "while",
    }
)


def _plain_line(line: str) -> bool:
    """Whether ``line`` is made only of ordinary word characters and reserved
    words cannot close or change the open construct: no quote, substitution
    opener, redirection, operator, comment or closing keyword."""
    if not _PLAIN_CHARS.issuperset(line):
        return False
    return not any(word in _RESERVED_WORDS for word in line.split())


class PendingLines:
    """
    The lines a shell fed one line at a time keeps while a construct is
    still being written -- an open ``if``, quote or here-document -- until
    the input completes, as bash does at its ``> `` prompt.

    Parsing the whole buffer again for every line of a here-document body
    costs more with each line, so a large payload pasted into
    ``base64 -d << EOF`` would block the reactor for minutes. A body line
    cannot change the parse; only the delimiter line, found by the
    scanner's own rule (see :func:`~cowrie.shell.prescan.ends_body`), can.
    So body lines are only stored, and the buffer needs parsing again only
    once the last awaited delimiter arrives. Body lines past
    max_heredoc_size, counted over all bodies of the pending input, are
    dropped, so the buffer stays bounded however many here-documents are
    open; the caller has logged the input already.

    The same holds for an open compound command or substitution: a line of
    plain words, or a line that is a complete command list on its own,
    cannot close the construct, so it is stored without parsing the whole
    construct again. The shell probes the open construct before allowing
    this, and the stored lines are parsed as part of the construct once a
    line that can change it arrives.
    """

    _log = Logger()

    def __init__(self, complete_line: Callable[[str], bool] | None = None) -> None:
        self.lines: list[str] = []
        self.complete_line = complete_line
        # Lines consumed before the pending ones, so errors name their line
        # in the whole input.
        self.lines_fed: int = 0
        # The here-documents whose delimiter is still awaited (in order),
        # the characters of all bodies kept so far, and the body lines
        # dropped past max_heredoc_size.
        self.heredoc_wait: list[HereDoc] = []
        self.heredoc_size: int = 0
        self.heredoc_dropped: int = 0
        self.plain_lines_ok: bool = False
        self.complete_lines_ok: bool = False
        self.stripped_size: int = 0

    def __bool__(self) -> bool:
        return bool(self.lines)

    @property
    def first_line(self) -> int:
        """The line number of the first pending line in the whole input."""
        return self.lines_fed + 1

    def text(self) -> str:
        """The pending lines as the input they came from: each one ends in
        a newline, so an empty line typed into a here-document is a body
        line and a trailing backslash still awaits the next line."""
        return "\n".join(self.lines) + "\n"

    def add(self, line: str) -> bool:
        """Take one line; return whether the pending text must be parsed
        again. A here-document body line is only stored (or dropped past
        the size limit), and returns False; while a construct accepts plain
        lines or complete commands, one is only stored and returns False as
        well. A delimiter line is lifted out with the body and parsed, as
        is every line that can close or change the construct."""
        if self.heredoc_wait:
            if self._body_line(line):
                return False
            self.lines.append(line)
            return True
        if (
            self.plain_lines_ok
            and self.stripped_size + len(line) + 1 <= max_input_size() + 1
            and (
                _plain_line(line)
                or (
                    self.complete_lines_ok
                    and self.complete_line is not None
                    and self.complete_line(line)
                )
            )
        ):
            self.lines.append(line)
            self.stripped_size += len(line) + 1
            return False
        self.lines.append(line)
        self.stripped_size += len(line) + 1
        return True

    def await_incomplete(
        self,
        incomplete: Incomplete,
        *,
        plain_lines_ok: bool,
        complete_lines_ok: bool = False,
    ) -> None:
        """Note, after a parse that came back incomplete, what the input
        still needs: the here-document delimiters it waits for (none unless
        the input ended inside a body, which may also sit inside an open
        ``$(`` or ``(``), and whether plain lines or complete commands can
        be stored without parsing the construct again (the shell checks
        that with a probe and the parser)."""
        self.heredoc_wait = list(incomplete.heredocs)
        self.plain_lines_ok = plain_lines_ok and not self.heredoc_wait
        self.complete_lines_ok = complete_lines_ok and not self.heredoc_wait

    def discard(self) -> None:
        """Forget the pending lines, counting them as consumed."""
        self.lines_fed += len(self.lines) + self.heredoc_dropped
        self.lines.clear()
        self.heredoc_wait = []
        self.heredoc_size = 0
        self.heredoc_dropped = 0
        self.plain_lines_ok = False
        self.complete_lines_ok = False
        self.stripped_size = 0

    def _body_line(self, line: str) -> bool:
        """Take a line that arrives while a here-document body is open.
        Returns False for the line that ends the last awaited body, which
        the caller then adds and parses; True when the line was stored or
        dropped."""
        awaited = self.heredoc_wait[0]
        limit = max_heredoc_size()
        if ends_body(line, awaited.delimiter, awaited.strip_tabs):
            del self.heredoc_wait[0]
            if not self.heredoc_wait:
                return False
        elif self.heredoc_size + len(line) + 1 > limit:
            if not self.heredoc_dropped:
                self._log.info(
                    "here-document body truncated to {limit} characters",
                    limit=limit,
                )
            self.heredoc_dropped += 1
            return True
        else:
            self.heredoc_size += len(line) + 1
        self.lines.append(line)
        return True
