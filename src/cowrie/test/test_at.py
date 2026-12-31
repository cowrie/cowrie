# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for atq and atrm on a system where no job waits, compared
# ABOUTME: with at 3.2.5 of Debian 12.

from __future__ import annotations

from cowrie.commands.at import USAGE
from cowrie.test.shell_session import ShellSessionTestCase


class ShellAtQueueTests(ShellSessionTestCase):
    def test_atq_prints_nothing(self) -> None:
        for line in ("atq", "/usr/bin/atq", "atq -q b", "atq 3"):
            with self.subTest(line=line):
                self.assertEqual(self._run(line + "; echo $?"), b"0\n")

    def test_atq_with_a_job_that_is_no_number(self) -> None:
        self.assertEqual(
            self._run("atq extra; echo $?"),
            b"atq: invalid job number\n1\n",
        )

    def test_atq_with_an_option_it_does_not_have(self) -> None:
        self.assertEqual(
            self._run("atq -x; echo $?"),
            b"atq: invalid option -- 'x'\n" + USAGE.encode() + b"1\n",
        )

    def test_atrm_finds_no_job(self) -> None:
        self.assertEqual(
            self._run("atrm 5 7; echo $?"),
            b"Cannot find jobid 5\nCannot find jobid 7\n1\n",
        )

    def test_atrm_with_a_job_that_is_no_number(self) -> None:
        self.assertEqual(self._run("atrm x; echo $?"), b"at: unknown jobid: x\n1\n")

    def test_atrm_alone(self) -> None:
        self.assertEqual(self._run("atrm; echo $?"), USAGE.encode() + b"1\n")
