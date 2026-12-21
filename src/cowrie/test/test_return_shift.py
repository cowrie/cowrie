# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: End-to-end tests for the return and shift builtins, driven through
# ABOUTME: the protocol. Expected output is that of bash 5.2.

from __future__ import annotations

import unittest

from cowrie.test.shell_session import ShellSessionTestCase


class ReturnShiftTests(ShellSessionTestCase):
    """return and shift, run through the shell."""

    # -- return --------------------------------------------------------------

    def test_return_ends_the_function_with_a_status(self) -> None:
        for line, expected in (
            ("f() { return 4; }; f; echo $?", b"4\n"),
            ("f() { echo a; return 0; echo b; }; f; echo $?", b"a\n0\n"),
            ("f() { false; return; }; f; echo $?", b"1\n"),
            ("f() { true; return; }; f; echo $?", b"0\n"),
            ("f() { return 300; }; f; echo $?", b"44\n"),
            ("f() { return -1; }; f; echo $?", b"255\n"),
            ("f() { return 0; }; if f; then echo yes; fi", b"yes\n"),
            (
                "f() { if true; then return 2; fi; echo no; }; f || echo failed $?",
                b"failed 2\n",
            ),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_return_leaves_loops_groups_and_case(self) -> None:
        for line, expected in (
            (
                "f() { for i in 1 2 3; do if [ $i = 2 ]; then return 7; fi; "
                "echo $i; done; echo end; }; f; echo $?",
                b"1\n7\n",
            ),
            (
                "f() { while true; do return 5; done; }; "
                "for j in a b; do f; echo $j $?; done",
                b"a 5\nb 5\n",
            ),
            (
                "f() { { return 6; } > /dev/null; echo no; }; f; echo $?; echo out",
                b"6\nout\n",
            ),
            ("f() { case a in a) return 11;; esac; echo no; }; f; echo $?", b"11\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_return_ends_only_the_innermost_function(self) -> None:
        self.assertEqual(
            self._run(
                "f() { g; echo back $?; }; g() { return 9; echo no; }; f; echo $?"
            ),
            b"back 9\n0\n",
        )

    def test_return_in_a_child_of_the_function_ends_that_child(self) -> None:
        for line, expected in (
            ("f() { (return 3); echo sub $?; }; f; echo $?", b"sub 3\n0\n"),
            (
                "f() { echo x | while read l; do return 8; done; echo pipe $?; }; "
                "f; echo $?",
                b"pipe 8\n0\n",
            ),
            ('f() { return 2; }; x=$(f; echo in $?); echo "$x"', b"in 2\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_return_misused(self) -> None:
        outside = (
            b"-bash: return: can only `return' from a function or sourced script\n"
        )
        for line, expected in (
            ("return 3; echo $?", outside + b"2\n"),
            ("return; echo $?", outside + b"2\n"),
            (
                "f() { return abc; echo after; }; f; echo $?",
                b"-bash: return: abc: numeric argument required\n2\n",
            ),
            (
                "f() { return 1 2; echo after; }; f; echo $?",
                b"-bash: return: too many arguments\n1\n",
            ),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_return_takes_only_a_decimal_number_of_64_bits(self) -> None:
        for arg, expected in (
            ("1_0", None),
            ("9223372036854775808", None),
            ("-9223372036854775809", None),
            ("9223372036854775807", b"255\n"),
            ("-9223372036854775808", b"0\n"),
            ("' +7 '", b"7\n"),
        ):
            with self.subTest(arg=arg):
                if expected is None:
                    expected = (
                        f"-bash: return: {arg}: numeric argument required\n2\n"
                    ).encode()
                self.assertEqual(
                    self._run(f"f() {{ return {arg}; }}; f; echo $?"), expected
                )

    # -- shift ---------------------------------------------------------------

    def test_shift_drops_the_first_parameters(self) -> None:
        for line, expected in (
            ("f() { echo $# $1; shift; echo $# $1; }; f a b c", b"3 a\n2 b\n"),
            ('f() { shift 2; echo $# "$@"; }; f a b c', b"1 c\n"),
            ("f() { shift 0; echo rc=$? $#; }; f a b", b"rc=0 2\n"),
            ("f() { shift 3; echo rc=$? $#; }; f a b c", b"rc=0 0\n"),
            ('f() { shift; echo "$1|$2|$#"; }; f a b', b"b||1\n"),
            ('set -- a b c; shift; echo $# $1 "$@" "$*"', b"2 b b c b c\n"),
            (
                "f() { while [ $# -gt 0 ]; do echo $1; shift; done; }; f a b c",
                b"a\nb\nc\n",
            ),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_shift_past_the_last_parameter_changes_nothing(self) -> None:
        for line, expected in (
            ('f() { shift 5; echo rc=$? $# "$@"; }; f a b c', b"rc=1 3 a b c\n"),
            ("f() { shift; echo rc=$? $#; }; f", b"rc=1 0\n"),
            ("shift; echo rc=$?", b"rc=1\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_shift_misused(self) -> None:
        for line, expected in (
            (
                "f() { shift abc; echo rc=$? $#; }; f a b",
                b"-bash: shift: abc: numeric argument required\nrc=1 2\n",
            ),
            (
                "f() { shift -1; echo rc=$? $#; }; f a b",
                b"-bash: shift: -1: shift count out of range\nrc=1 2\n",
            ),
            (
                "f() { shift 1 2; echo rc=$? $#; }; f a b",
                b"-bash: shift: too many arguments\nrc=1 2\n",
            ),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected)

    def test_shift_takes_only_a_decimal_number_of_64_bits(self) -> None:
        for arg in ("1_0", "9223372036854775808"):
            with self.subTest(arg=arg):
                self.assertEqual(
                    self._run(f"f() {{ shift {arg}; echo rc=$? $#; }}; f a b"),
                    f"-bash: shift: {arg}: numeric argument required\nrc=1 2\n".encode(),
                )
        self.assertEqual(
            self._run("f() { shift ' +1 '; echo rc=$? $#; }; f a b"), b"rc=0 1\n"
        )

    def test_function_that_tries_a_tool_under_several_paths(self) -> None:
        # A script sent over SSH defines these two functions to check each
        # tool it needs: the name is shifted off, the rest is run, and the
        # function returns at the first path that works.
        script = (
            "find_utility() { name=$1; shift; "
            'if try "$name" "$@"; then return 0; fi; '
            "for dir in /usr/bin /bin; do "
            'if try "$dir/$name" "$@"; then return 0; fi; done; return 1; }; '
            'try() { "$@" </dev/null >/dev/null 2>&1; }; '
            "for tool in uname true cat nosuchtool; do "
            'find_utility "$tool"; echo "$tool $?"; done'
        )
        self.assertEqual(self._run(script), b"uname 0\ntrue 0\ncat 0\nnosuchtool 1\n")


if __name__ == "__main__":
    unittest.main()
