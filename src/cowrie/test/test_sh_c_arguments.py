# SPDX-FileCopyrightText: 2026 RLalithSeeker
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the arguments after the commands of `sh -c`, which are $0
# ABOUTME: and the positional parameters and not part of the commands.

from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase


class ShCArgumentsTests(ShellSessionTestCase):
    def test_arguments(self) -> None:
        for line, expected in (
            ("sh -c 'echo $0 $1' a b", b"a b\n"),
            ("bash -c 'echo $#: $@' x y z", b"2: y z\n"),
            ("bash -c 'shift; echo $1' x y z", b"z\n"),
            ("sh -c 'echo $0 $#'", b"sh 0\n"),
            ("sh -c echo hi", b"\n"),
            ("bash -c nosuch name", b"name: line 1: nosuch: command not found\n"),
        ):
            with self.subTest(line):
                self.assertEqual(self._run(line), expected)

    def test_no_commands(self) -> None:
        for line, expected in (
            ("bash -c; echo $?", b"bash: -c: option requires an argument\n2\n"),
            (
                "/bin/bash -c; echo $?",
                b"/bin/bash: -c: option requires an argument\n2\n",
            ),
            ("sh -c; echo $?", b"sh: 0: -c requires an argument\n2\n"),
            ("bash -c ''; echo $?", b"0\n"),
            ("sh -c ''; echo $?", b"0\n"),
        ):
            with self.subTest(line):
                self.assertEqual(self._run(line), expected)
