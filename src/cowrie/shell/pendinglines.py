# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Holds the lines of a shell construct still being typed at the `> `
# ABOUTME: prompt, storing here-document body lines without reparsing them.

from __future__ import annotations

from typing import TYPE_CHECKING

from twisted.logger import Logger

from cowrie.shell.bashparse import max_heredoc_size
from cowrie.shell.prescan import ends_body

if TYPE_CHECKING:
    from collections.abc import Sequence

    from cowrie.shell.prescan import HereDoc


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
    """

    _log = Logger()

    def __init__(self) -> None:
        self.lines: list[str] = []
        # Lines consumed before the pending ones, so errors name their line
        # in the whole input.
        self.lines_fed: int = 0
        # The here-documents whose delimiter is still awaited (in order),
        # the characters of all bodies kept so far, and the body lines
        # dropped past max_heredoc_size.
        self.heredoc_wait: list[HereDoc] = []
        self.heredoc_size: int = 0
        self.heredoc_dropped: int = 0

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
        the size limit), and returns False."""
        if self.heredoc_wait and self._body_line(line):
            return False
        self.lines.append(line)
        return True

    def await_heredocs(self, heredocs: Sequence[HereDoc]) -> None:
        """Note, after a parse that came back incomplete, which
        here-document delimiters it waits for: none unless the input ended
        inside a body, which may also sit inside an open ``$(`` or ``(``."""
        self.heredoc_wait = list(heredocs)

    def discard(self) -> None:
        """Forget the pending lines, counting them as consumed."""
        self.lines_fed += len(self.lines) + self.heredoc_dropped
        self.lines.clear()
        self.heredoc_wait = []
        self.heredoc_size = 0
        self.heredoc_dropped = 0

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
