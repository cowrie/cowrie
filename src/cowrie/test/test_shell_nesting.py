# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests that a deeply nested command line gives a syntax error in a
# ABOUTME: live shell session and leaves the session working for the next line.

from __future__ import annotations

from cowrie.test.test_input_size import PROMPT, InputSizeTestCase


class DeepNestingSessionTests(InputSizeTestCase):
    def test_session_survives_deep_nesting(self) -> None:
        self.proto.lineReceived(b"( " * 2000 + b"echo deep" + b" )" * 2000)
        self.assertIn(b"syntax error", self.tr.value())
        self.tr.clear()
        self.proto.lineReceived(b"echo still_alive")
        self.assertEqual(self.tr.value(), b"still_alive\n" + PROMPT)
