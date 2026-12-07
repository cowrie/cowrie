# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the "&" control operator: it ends a list, which runs in a
# ABOUTME: subshell as a job, and the shell goes on with the next command.

from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.shell.bashparse import BashParser, Statement, Subshell, SyntaxError_
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport
from cowrie.test.test_bashparse import FakeContext

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class BackgroundParseTests(unittest.TestCase):
    """How the parser groups a line that holds a "&"."""

    def _parse(self, line: str) -> list[Statement]:
        return BashParser(FakeContext()).parse(line)

    def test_ampersand_ends_a_statement(self) -> None:
        job, after = self._parse("echo a & echo c")
        assert isinstance(job, Subshell)
        self.assertTrue(job.background)
        assert not isinstance(after, SyntaxError_)
        self.assertEqual(after.op, ";")

    def test_ampersand_takes_the_whole_and_or_list(self) -> None:
        _, job, _ = self._parse("echo x; false && echo a || echo b & echo c")
        assert isinstance(job, Subshell)
        self.assertEqual(job.op, ";")
        ops = [s.op for s in job.statements if not isinstance(s, SyntaxError_)]
        self.assertEqual(ops, [None, "&&", "||"])

    def test_quoted_and_escaped_ampersand_is_text(self) -> None:
        for line in ('echo "a & b"', "echo a \\& b", "echo a 2>&1", "echo a &>f"):
            statements = self._parse(line)
            self.assertEqual(len(statements), 1, line)
            self.assertNotIsInstance(statements[0], Subshell, line)

    def test_misplaced_ampersand_is_a_syntax_error(self) -> None:
        # The token bash 5.3 names for each line.
        for line, token in (
            ("& echo a", "&"),
            ("echo a ; & echo b", "&"),
            ("echo a & & echo b", "&"),
            ("echo a && & echo b", "&"),
            ("echo a & ; echo b", ";"),
            ("echo a & && echo b", "&&"),
            ("echo a & || echo b", "||"),
        ):
            last = self._parse(line)[-1]
            assert isinstance(last, SyntaxError_), line
            self.assertEqual(last.token, token, line)


class BackgroundRunTests(unittest.TestCase):
    """What a line with a "&" does in an interactive shell."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, line: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line.encode())
        value = bytes(self.tr.value())
        if value.endswith(PROMPT):
            value = value[: -len(PROMPT)]
        return value

    def test_job_notice_then_both_commands(self) -> None:
        self.assertRegex(self._run("echo a & echo c"), rb"^\[1\] \d+\na\nc\n$")

    def test_trailing_ampersand(self) -> None:
        self.assertRegex(self._run("echo a &"), rb"^\[1\] \d+\na\n$")

    def test_job_numbers_count_up(self) -> None:
        self.assertRegex(
            self._run("echo a & echo b &"), rb"^\[1\] \d+\na\n\[2\] \d+\nb\n$"
        )

    def test_starting_a_job_succeeds(self) -> None:
        self.assertRegex(self._run("false & echo $?"), rb"^\[1\] \d+\n0\n$")

    def test_and_or_list_runs_as_one_job(self) -> None:
        self.assertRegex(self._run("false && echo x & echo y"), rb"^\[1\] \d+\ny\n$")
        self.assertRegex(self._run("true && echo x & echo y"), rb"^\[2\] \d+\nx\ny\n$")

    def test_job_runs_in_a_subshell(self) -> None:
        self.assertRegex(self._run("cd /tmp & pwd"), rb"^\[1\] \d+\n/root\n$")
        self.assertRegex(self._run('v=1 & echo "[$v]"'), rb"^\[2\] \d+\n\[\]\n$")
        self.assertRegex(self._run("exit 3 & echo here"), rb"^\[3\] \d+\nhere\n$")

    def test_subshell_with_redirections_after_a_job(self) -> None:
        line = (
            "echo a >/dev/null 2>&1 & ( echo b; echo c ) </dev/null >/dev/null 2>&1 &"
        )
        self.assertRegex(self._run(line), rb"^\[1\] \d+\n\[2\] \d+\n$")

    def test_no_job_notice_without_a_terminal(self) -> None:
        self.assertEqual(self._run("bash -c 'echo a & echo c'"), b"a\nc\n")
        self.assertEqual(self._run('v=$(echo s & echo t); echo "[$v]"'), b"[s\nt]\n")

    def test_misplaced_ampersand_reports_the_token(self) -> None:
        self.assertEqual(
            self._run("echo a & ; echo b"),
            b"-bash: syntax error near unexpected token `;'\n",
        )
