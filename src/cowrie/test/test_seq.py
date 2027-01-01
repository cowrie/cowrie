# SPDX-FileCopyrightText: 2026 Jose Alberto Delgado Cruz
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for seq, which prints a sequence of numbers, compared with
# ABOUTME: seq of GNU coreutils 9.1.

from __future__ import annotations

from unittest import mock

from cowrie.commands import seq
from cowrie.commands.seq import HELP, TRY_HELP, VERSION
from cowrie.test.shell_session import ShellSessionTestCase


class ShellSeqTests(ShellSessionTestCase):
    def test_last_only(self) -> None:
        self.assertEqual(self._run("seq 3"), b"1\n2\n3\n")
        self.assertEqual(self._run("/usr/bin/seq 3"), b"1\n2\n3\n")

    def test_first_and_last(self) -> None:
        self.assertEqual(self._run("seq 2 4"), b"2\n3\n4\n")

    def test_increment(self) -> None:
        self.assertEqual(self._run("seq 1 3 10"), b"1\n4\n7\n10\n")
        self.assertEqual(self._run("seq 5 -2 0"), b"5\n3\n1\n")

    def test_empty_range_prints_nothing(self) -> None:
        self.assertEqual(self._run("seq 5 1; echo $?"), b"0\n")

    def test_negative_numbers_are_operands(self) -> None:
        self.assertEqual(self._run("seq -2 0"), b"-2\n-1\n0\n")
        self.assertEqual(self._run("seq -1 -1 -3"), b"-1\n-2\n-3\n")

    def test_fixed_point_does_not_drift(self) -> None:
        self.assertEqual(self._run("seq 0 0.1 0.5"), b"0.0\n0.1\n0.2\n0.3\n0.4\n0.5\n")
        self.assertEqual(self._run("seq 1 0.5 2"), b"1.0\n1.5\n2.0\n")

    def test_separator(self) -> None:
        self.assertEqual(self._run("seq -s , 3"), b"1,2,3\n")
        self.assertEqual(self._run("seq --separator=' ' 3"), b"1 2 3\n")

    def test_equal_width(self) -> None:
        self.assertEqual(self._run("seq -w 8 10"), b"08\n09\n10\n")
        self.assertEqual(self._run("seq -w -1 1"), b"-1\n00\n01\n")

    def test_format(self) -> None:
        self.assertEqual(self._run("seq -f 'n%02g' 2"), b"n01\nn02\n")
        self.assertEqual(self._run("seq -f %.2f 1 2"), b"1.00\n2.00\n")
        self.assertEqual(self._run("seq -f '%g%%' 1"), b"1%\n")

    def test_bad_format(self) -> None:
        self.assertEqual(
            self._run("seq -f abc 1; echo $?"),
            b"seq: format 'abc' has no % directive\n1\n",
        )
        self.assertEqual(
            self._run("seq -f %d 1; echo $?"),
            b"seq: format '%d' has unknown %d directive\n1\n",
        )
        self.assertEqual(
            self._run("seq -f %g%g 1; echo $?"),
            b"seq: format '%g%g' has too many % directives\n1\n",
        )

    def test_format_with_equal_width(self) -> None:
        self.assertEqual(
            self._run("seq -w -f %g 1; echo $?"),
            b"seq: format string may not be specified when printing equal "
            b"width strings\n" + TRY_HELP.encode() + b"1\n",
        )

    def test_operand_errors(self) -> None:
        self.assertEqual(
            self._run("seq; echo $?"),
            b"seq: missing operand\n" + TRY_HELP.encode() + b"1\n",
        )
        self.assertEqual(
            self._run("seq 1 2 3 4; echo $?"),
            b"seq: extra operand '4'\n" + TRY_HELP.encode() + b"1\n",
        )
        self.assertEqual(
            self._run("seq x; echo $?"),
            b"seq: invalid floating point argument: 'x'\n" + TRY_HELP.encode() + b"1\n",
        )
        self.assertEqual(
            self._run("seq 1 0 3; echo $?"),
            b"seq: invalid Zero increment value: '0'\n" + TRY_HELP.encode() + b"1\n",
        )

    def test_operand_must_be_plain_decimal(self) -> None:
        for arg in ("1_0", "1_000", "1e", "0x"):
            with self.subTest(arg=arg):
                self.assertEqual(
                    self._run(f"seq '{arg}'; echo $?"),
                    f"seq: invalid floating point argument: '{arg}'\n".encode()
                    + TRY_HELP.encode()
                    + b"1\n",
                )

    def test_option_errors(self) -> None:
        self.assertEqual(
            self._run("seq -x 1; echo $?"),
            b"seq: invalid option -- 'x'\n" + TRY_HELP.encode() + b"1\n",
        )
        self.assertEqual(
            self._run("seq --bogus 1; echo $?"),
            b"seq: unrecognized option '--bogus'\n" + TRY_HELP.encode() + b"1\n",
        )

    def test_help_and_version(self) -> None:
        self.assertEqual(self._run("seq --help"), HELP.encode())
        self.assertEqual(self._run("seq --version"), VERSION.encode())

    def test_in_a_loop(self) -> None:
        self.assertEqual(
            self._run("for i in $(seq 3); do echo x$i; done"), b"x1\nx2\nx3\n"
        )

    def test_output_is_capped(self) -> None:
        with mock.patch.object(seq, "MAX_NUMBERS", 5):
            self.assertEqual(self._run("seq 1000000000"), b"1\n2\n3\n4\n5\n")
