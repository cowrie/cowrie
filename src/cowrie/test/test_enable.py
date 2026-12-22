# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the bash builtin enable, compared with bash 5.2 of
# ABOUTME: Debian 12.

from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase


class ShellEnableTests(ShellSessionTestCase):
    def test_alone_it_lists_the_builtins(self) -> None:
        lines = self._run("enable").split(b"\n")
        self.assertEqual(lines[:3], [b"enable .", b"enable :", b"enable ["])
        self.assertEqual(lines[60], b"enable wait")
        self.assertEqual(lines[61:], [b""])

    def test_a_builtin_is_accepted(self) -> None:
        self.assertEqual(self._run("enable echo cd; echo $?"), b"0\n")

    def test_another_name_is_refused(self) -> None:
        self.assertEqual(
            self._run("enable foo; echo $?"),
            b"-bash: enable: foo: not a shell builtin\n1\n",
        )

    def test_no_builtin_is_switched_off(self) -> None:
        self.assertEqual(self._run("enable -n; echo $?"), b"0\n")

    def test_an_option_it_does_not_have(self) -> None:
        self.assertEqual(
            self._run("enable -x; echo $?"),
            b"-bash: enable: -x: invalid option\n"
            b"enable: usage: enable [-a] [-dnps] [-f filename] [name ...]\n2\n",
        )
