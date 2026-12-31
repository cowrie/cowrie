# SPDX-FileCopyrightText: 2026 Jose Alberto Delgado Cruz
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for nproc, which counts the processors in the emulated
# ABOUTME: /proc/cpuinfo, compared with nproc of GNU coreutils 9.1.

from __future__ import annotations

from cowrie.commands.nproc import HELP, TRY_HELP, VERSION
from cowrie.test.shell_session import ShellSessionTestCase


class ShellNprocTests(ShellSessionTestCase):
    def _cpus(self) -> int:
        return int(self._run("grep -c ^processor /proc/cpuinfo").decode().strip())

    def test_counts_the_processors_of_cpuinfo(self) -> None:
        cpus = self._cpus()
        self.assertGreaterEqual(cpus, 1)
        for line in ("nproc", "/usr/bin/nproc", "nproc --all"):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), f"{cpus}\n".encode())

    def test_ignore_leaves_at_least_one(self) -> None:
        cpus = self._cpus()
        self.assertEqual(
            self._run("nproc --ignore=1"), f"{max(cpus - 1, 1)}\n".encode()
        )
        self.assertEqual(self._run("nproc --ignore 99"), b"1\n")

    def test_ignore_needs_a_number(self) -> None:
        self.assertEqual(
            self._run("nproc --ignore=x; echo $?"),
            b"nproc: invalid number: 'x'\n1\n",
        )

    def test_help_and_version(self) -> None:
        self.assertEqual(self._run("nproc --help"), HELP.encode())
        self.assertEqual(self._run("nproc --version"), VERSION.encode())

    def test_options_it_does_not_have(self) -> None:
        self.assertEqual(
            self._run("nproc -x; echo $?"),
            b"nproc: invalid option -- 'x'\n" + TRY_HELP.encode() + b"1\n",
        )
        self.assertEqual(
            self._run("nproc --bogus; echo $?"),
            b"nproc: unrecognized option '--bogus'\n" + TRY_HELP.encode() + b"1\n",
        )

    def test_extra_operand(self) -> None:
        self.assertEqual(
            self._run("nproc foo; echo $?"),
            b"nproc: extra operand 'foo'\n" + TRY_HELP.encode() + b"1\n",
        )
