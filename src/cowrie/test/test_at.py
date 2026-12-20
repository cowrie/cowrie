# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for atq and atrm on a system where no job waits, compared
# ABOUTME: with at 3.2.5 of Debian 12.

from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.commands.at import USAGE
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellAtQueueTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        return output

    def test_atq_prints_nothing(self) -> None:
        for line in (b"atq", b"/usr/bin/atq", b"atq -q b", b"atq 3"):
            with self.subTest(line=line):
                self.assertEqual(self.run_line(line + b"; echo $?"), b"0\n" + PROMPT)

    def test_atq_with_a_job_that_is_no_number(self) -> None:
        self.assertEqual(
            self.run_line(b"atq extra; echo $?"),
            b"atq: invalid job number\n1\n" + PROMPT,
        )

    def test_atq_with_an_option_it_does_not_have(self) -> None:
        self.assertEqual(
            self.run_line(b"atq -x; echo $?"),
            b"atq: invalid option -- 'x'\n" + USAGE.encode() + b"1\n" + PROMPT,
        )

    def test_atrm_finds_no_job(self) -> None:
        self.assertEqual(
            self.run_line(b"atrm 5 7; echo $?"),
            b"Cannot find jobid 5\nCannot find jobid 7\n1\n" + PROMPT,
        )

    def test_atrm_with_a_job_that_is_no_number(self) -> None:
        self.assertEqual(
            self.run_line(b"atrm x; echo $?"), b"at: unknown jobid: x\n1\n" + PROMPT
        )

    def test_atrm_alone(self) -> None:
        self.assertEqual(
            self.run_line(b"atrm; echo $?"), USAGE.encode() + b"1\n" + PROMPT
        )
