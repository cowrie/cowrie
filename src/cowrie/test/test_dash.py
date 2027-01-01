# SPDX-FileCopyrightText: 2026 sewmo
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests that dash runs commands, as sh and bash do.

from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase


class ShellDashTests(ShellSessionTestCase):
    def test_command_string(self) -> None:
        self.assertEqual(self._run("dash -c 'echo hi'"), b"hi\n")

    def test_bin_path(self) -> None:
        self.assertEqual(self._run("/bin/dash -c 'echo hi'"), b"hi\n")

    def test_usr_bin_path(self) -> None:
        self.assertEqual(self._run("/usr/bin/dash -c 'echo hi'"), b"hi\n")

    def test_piped_input(self) -> None:
        self.assertEqual(self._run("echo 'echo hi' | dash"), b"hi\n")

    def test_exit_code(self) -> None:
        self.assertEqual(self._run("dash -c 'exit 3'; echo $?"), b"3\n")
