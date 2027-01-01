# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the test / [ conditional utility and the true / false programs.
# ABOUTME: Exit codes are observed through $? so the shell integration is exercised too.

from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.shell import fs
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class TestTrueFalseTests(unittest.TestCase):
    """The true / false utilities and the test / [ conditional."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _status(self, line: str) -> bytes:
        """Run ``line`` then return what ``echo $?`` prints (without the prompt)."""
        self.tr.clear()
        self.proto.lineReceived(f"{line}; echo $?".encode())
        return bytes(self.tr.value())[: -len(PROMPT)]

    # -- true / false -------------------------------------------------------

    def test_true_exit_zero(self) -> None:
        self.assertEqual(self._status("true"), b"0\n")

    def test_false_exit_one(self) -> None:
        self.assertEqual(self._status("false"), b"1\n")

    def test_true_short_circuit(self) -> None:
        self.tr.clear()
        self.proto.lineReceived(b"true && echo yes")
        self.assertEqual(self.tr.value(), b"yes\n" + PROMPT)

    def test_false_short_circuit(self) -> None:
        self.tr.clear()
        self.proto.lineReceived(b"false || echo recovered")
        self.assertEqual(self.tr.value(), b"recovered\n" + PROMPT)

    # -- file tests ---------------------------------------------------------

    def test_dir_exists(self) -> None:
        self.assertEqual(self._status("test -d /etc"), b"0\n")

    def test_dir_on_file_is_false(self) -> None:
        self.assertEqual(self._status("test -d /etc/passwd"), b"1\n")

    def test_file_exists(self) -> None:
        self.assertEqual(self._status("test -f /etc/passwd"), b"0\n")

    def test_file_missing(self) -> None:
        self.assertEqual(self._status("test -f /no/such/path"), b"1\n")

    def test_exists_operator(self) -> None:
        self.assertEqual(self._status("test -e /etc"), b"0\n")

    def test_bracket_file_exists(self) -> None:
        self.assertEqual(self._status("[ -f /etc/passwd ]"), b"0\n")

    def test_file_test_empty_operand_is_false(self) -> None:
        # An empty path is not any kind of file. Matching bash, every file test
        # on "" is false; it must not crash resolving the empty path (an
        # attacker's `[ -w "$mnt" ]` with an unset variable hit an IndexError).
        for op in ("-e", "-f", "-d", "-w", "-r", "-x", "-L", "-s"):
            with self.subTest(op=op):
                self.assertEqual(self._status(f'[ {op} "" ]'), b"1\n")

    def test_symlink_test_sees_the_link_itself(self) -> None:
        # -L / -h ask about the entry, not its target, so a link to a file
        # satisfies both -L and -f.
        self.proto.fs.link_entry(
            ["lnk", fs.T_LINK, 0, 0, 0, 0o777, 0, [], "/etc/passwd", None], "/tmp"
        )
        self.assertEqual(self._status("[ -L /tmp/lnk ]"), b"0\n")
        self.assertEqual(self._status("[ -h /tmp/lnk ]"), b"0\n")
        self.assertEqual(self._status("[ -f /tmp/lnk ]"), b"0\n")
        self.assertEqual(self._status("[ -L /etc/passwd ]"), b"1\n")

    # -- string tests -------------------------------------------------------

    def test_string_equal(self) -> None:
        self.assertEqual(self._status("[ abc = abc ]"), b"0\n")

    def test_string_not_equal(self) -> None:
        self.assertEqual(self._status("[ abc != xyz ]"), b"0\n")

    def test_string_empty(self) -> None:
        self.assertEqual(self._status("[ -z '' ]"), b"0\n")

    def test_string_nonempty(self) -> None:
        self.assertEqual(self._status("[ -n hello ]"), b"0\n")

    def test_single_arg_nonempty_true(self) -> None:
        self.assertEqual(self._status("[ hello ]"), b"0\n")

    def test_single_arg_empty_false(self) -> None:
        self.assertEqual(self._status("[ '' ]"), b"1\n")

    # -- integer tests ------------------------------------------------------

    def test_int_eq(self) -> None:
        self.assertEqual(self._status("[ 5 -eq 5 ]"), b"0\n")

    def test_int_lt(self) -> None:
        self.assertEqual(self._status("[ 3 -lt 5 ]"), b"0\n")

    def test_int_ge_false(self) -> None:
        self.assertEqual(self._status("[ 3 -ge 5 ]"), b"1\n")

    def test_int_non_numeric_errors(self) -> None:
        # A non-integer operand is a usage error: exit status 2.
        out = self._status("[ x -eq 5 ]")
        self.assertIn(b"integer expression expected", out)
        self.assertTrue(out.endswith(b"2\n"))

    # -- negation and combination ------------------------------------------

    def test_negation(self) -> None:
        self.assertEqual(self._status("[ ! -f /no/such/path ]"), b"0\n")

    def test_and_combiner(self) -> None:
        self.assertEqual(self._status("[ -d /etc -a -f /etc/passwd ]"), b"0\n")

    def test_or_combiner(self) -> None:
        self.assertEqual(self._status("[ -f /no/such -o -d /etc ]"), b"0\n")

    def test_three_arg_and(self) -> None:
        # `test STR1 -a STR2`: true when both strings are non-empty (deprecated
        # but still used). The 3-arg form must not be read as a binary operator.
        self.assertEqual(self._status("[ a -a b ]"), b"0\n")

    def test_three_arg_and_empty_is_false(self) -> None:
        self.assertEqual(self._status("[ '' -a b ]"), b"1\n")

    def test_three_arg_or(self) -> None:
        self.assertEqual(self._status("[ '' -o b ]"), b"0\n")

    # -- grouping and precedence (expected values from bash) ----------------

    def test_parentheses(self) -> None:
        self.assertEqual(self._status("[ \\( 1 = 1 \\) ]"), b"0\n")
        self.assertEqual(self._status("[ \\( x \\) ]"), b"0\n")
        self.assertEqual(self._status("[ ! \\( 1 = 2 \\) ]"), b"0\n")

    def test_parentheses_group_or_inside_and(self) -> None:
        self.assertEqual(self._status("[ \\( a = b -o c = c \\) -a x = x ]"), b"0\n")
        self.assertEqual(self._status("[ a = a -a \\( b = c -o d = d \\) ]"), b"0\n")
        self.assertEqual(self._status("[ \\( a = b -o c = c \\) -a x = y ]"), b"1\n")

    def test_and_binds_tighter_than_or(self) -> None:
        self.assertEqual(self._status("[ 1 = 1 -o 2 = 3 -a 4 = 5 ]"), b"0\n")
        self.assertEqual(self._status("[ 1 = 2 -a 2 = 2 -o 3 = 3 ]"), b"0\n")

    def test_unclosed_parenthesis(self) -> None:
        out = self._status("[ \\( 1 = 1 ]")
        self.assertIn(b"[: `)' expected", out)
        self.assertTrue(out.endswith(b"2\n"))

    def test_integer_error_names_the_operand(self) -> None:
        self.assertIn(b"x: integer expression expected", self._status("[ 1 -eq x ]"))
        self.assertIn(b"y: integer expression expected", self._status("[ y -eq 1 ]"))
        self.assertIn(
            b"++1: integer expression expected", self._status("[ ++1 -eq 2 ]")
        )
        self.assertIn(
            b"--1: integer expression expected", self._status("[ --1 -eq 2 ]")
        )
        self.assertIn(
            "²: integer expression expected".encode(),
            self._status("[ ² -eq 2 ]"),
        )

    def test_negation_binds_tighter_than_and_or(self) -> None:
        self.assertEqual(self._status("[ ! 1 = 1 -o 1 = 1 ]"), b"0\n")
        self.assertEqual(self._status("[ ! 1 = 2 -a 1 = 2 ]"), b"1\n")
        self.assertEqual(self._status("[ ! \\( 1 = 2 \\) -a 1 = 2 ]"), b"1\n")
        self.assertEqual(self._status("[ ! -f /no/such -o -d /etc ]"), b"0\n")

    def test_three_arg_binary_operator_precedes_parens_and_negation(self) -> None:
        self.assertEqual(self._status("[ '(' = ')' ]"), b"1\n")
        out = self._status("[ '(' -eq ')' ]")
        self.assertIn(b"(: integer expression expected", out)
        self.assertTrue(out.endswith(b"2\n"))
        self.assertEqual(self._status("[ ! = ! ]"), b"0\n")
        self.assertEqual(self._status("[ ! -a x ]"), b"0\n")
        self.assertEqual(self._status("[ ! -a '' ]"), b"1\n")

    def test_unary_or_bang_before_closing_paren(self) -> None:
        self.assertEqual(self._status("[ \\( -n \\) -a 1 = 1 ]"), b"0\n")
        self.assertEqual(self._status("[ \\( ! \\) -a 1 = 1 ]"), b"0\n")
        self.assertEqual(self._status("[ \\( ! ! \\) -a 1 = 1 ]"), b"1\n")
        self.assertEqual(self._status("[ \\( ! -n \\) -a 1 = 1 ]"), b"1\n")

    def test_deep_nesting_and_negation_do_not_overflow_stack(self) -> None:
        deep = "[ " + "\\( " * 260 + "1 = 1 " + "\\) " * 260 + "]"
        out = self._status(deep)
        self.assertTrue(out.endswith(b"2\n"))
        many_nots = "[ " + "! " * 1000 + "1 = 1 ]"
        self.assertEqual(self._status(many_nots), b"0\n")

    # -- malformed ----------------------------------------------------------

    def test_bracket_missing_close(self) -> None:
        self.tr.clear()
        self.proto.lineReceived(b"[ -d /etc ")
        self.assertIn(b"missing `]'", self.tr.value())


if __name__ == "__main__":
    unittest.main()
