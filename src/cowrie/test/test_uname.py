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

    def test_version(self) -> None:
        out = self._run("uname --version")
        self.assertTrue(out.startswith(b"uname (GNU coreutils) 9.1\n"))
        self.assertEqual(self._run("uname -a --vers"), out)

    def test_long_option_prefixes_and_aliases(self) -> None:
        self.assertEqual(self._run("uname --kernel-n"), self._run("uname -s"))
        self.assertEqual(self._run("uname --sysname"), self._run("uname -s"))
        self.assertEqual(self._run("uname --release"), self._run("uname -r"))
        self.assertEqual(self._run("uname --mach"), self._run("uname -m"))

    def test_ambiguous_long_option(self) -> None:
        self.assertEqual(
            self._run("uname --ker; echo $?"),
            b"uname: option '--ker' is ambiguous; possibilities: "
            b"'--kernel-name' '--kernel-release' '--kernel-version'\n"
            b"Try 'uname --help' for more information.\n1\n",
        )

    def test_long_option_takes_no_argument(self) -> None:
        self.assertEqual(
            self._run("uname --all=x; echo $?"),
            b"uname: option '--all' doesn't allow an argument\n"
            b"Try 'uname --help' for more information.\n1\n",
        )

    def test_double_dash_ends_options(self) -> None:
        self.assertEqual(self._run("uname --"), self._run("uname -s"))
        self.assertIn(b"extra operand", self._run("uname -- -a; echo $?"))
