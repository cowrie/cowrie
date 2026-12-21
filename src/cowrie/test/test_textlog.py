# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The textlog output writes one line per event, with attacker input
# ABOUTME: shown as escapes rather than as control characters.

from __future__ import annotations

import io
import os
import tempfile
import unittest
from typing import Any
from unittest.mock import patch

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

from cowrie.output import textlog

# An SSH exec request's command reaches cowrie.command.input as sent.
COMMAND = "id\n2026-01-01T00:00:00Z forged \x1b]0;title\x07\x1b[2J"


def _write(fmt: str, event: dict[str, Any]) -> str:
    with patch.object(textlog.Output, "start", lambda self: None):
        out = textlog.Output()
    out.format = fmt
    buffer = io.StringIO()
    out.outfile = buffer  # type: ignore[assignment]
    out.write(event)
    return buffer.getvalue()


def _command_event(command: str = COMMAND) -> dict[str, Any]:
    return {
        "eventid": "cowrie.command.input",
        "timestamp": "2026-01-01T00:00:00Z",
        "session": "s1",
        "src_ip": "192.0.2.1",
        "sensor": "unitTest",
        "input": command,
        "message": f"CMD: {command}",
    }


class TextlogTests(unittest.TestCase):
    def test_text_line_has_no_control_characters(self) -> None:
        written = _write("text", _command_event())
        self.assertEqual(written.count("\n"), 1)
        self.assertNotIn("\x1b", written)
        self.assertNotIn("\x07", written)
        self.assertIn("id\\n2026", written)

    def test_cef_line_has_no_control_characters(self) -> None:
        written = _write("cef", _command_event())
        self.assertEqual(written.count("\n"), 1)
        self.assertNotIn("\x1b", written)
        self.assertNotIn("\x07", written)

    def test_plain_message_is_unchanged(self) -> None:
        self.assertEqual(
            _write("text", _command_event("uname -a")),
            "2026-01-01T00:00:00Z s1 CMD: uname -a\n",
        )


if __name__ == "__main__":
    unittest.main()
