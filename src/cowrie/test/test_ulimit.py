# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase


class ShellUlimitCommandTests(ShellSessionTestCase):
    """Test for cowrie/commands/ulimit.py."""

    def test_core_size_is_printed(self) -> None:
        self.assertEqual(self._run("ulimit -c; echo $?"), b"0\n0\n")

    def test_setting_the_core_size_prints_nothing(self) -> None:
        for line in ("ulimit -c 0", "ulimit -c unlimited", "ulimit -Sc 100"):
            with self.subTest(line=line):
                self.assertEqual(self._run(line + "; echo $?"), b"0\n")
