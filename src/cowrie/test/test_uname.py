# SPDX-FileCopyrightText: 2026 Aryamann Srivastava
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: uname must print the fields it is asked for in GNU order, with -p and -i
# ABOUTME: unknown as on Debian, and leave those two out of -a.

from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase


class UnameTests(ShellSessionTestCase):
    def test_processor_and_platform_are_unknown(self) -> None:
        for line in ("uname -p", "uname -i", "uname --processor"):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), b"unknown\n")

    def test_fields_in_gnu_order(self) -> None:
        machine = self._run("uname -m").strip()
        self.assertEqual(self._run("uname -i -p -m"), machine + b" unknown unknown\n")

    def test_all_leaves_out_unknown_fields(self) -> None:
        self.assertNotIn(b"unknown", self._run("uname -a"))
        self.assertEqual(self._run("uname -a"), self._run("uname -snrvmo"))
