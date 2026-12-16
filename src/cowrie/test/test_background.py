# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the "&" control operator: it ends a list, which runs in a
# ABOUTME: subshell as a job, and the shell goes on with the next command.

from __future__ import annotations

import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

from twisted.internet import task
from twisted.internet.protocol import connectionDone

from cowrie.shell import command, server
from cowrie.shell.bashparse import (
    BashParser,
    Negation,
    Statement,
    Subshell,
    SyntaxError_,
)
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.shell.realm import HoneyPotRealm
from cowrie.shell.telnet import HoneyPotTelnetSession
from cowrie.telnet.transport import CowrieTelnetTransport
from cowrie.test.eventcapture import capture_eventlog, events_of
from cowrie.test.fake_server import FakeAvatar
from cowrie.test.fake_transport import FakeTransport
from cowrie.test.shell_session import PROMPT, ShellSessionTestCase
from cowrie.test.test_bashparse import FakeContext


class BackgroundParseTests(unittest.TestCase):
    """How the parser groups a line that holds a "&"."""

    def _parse(self, line: str) -> list[Statement]:
        return BashParser(FakeContext()).parse(line).statements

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

    def test_bare_bang_before_ampersand_is_an_empty_job(self) -> None:
        for line in ("! &", "! & echo c"):
            job = self._parse(line)[0]
            assert isinstance(job, Subshell), line
            self.assertTrue(job.background, line)
            (negation,) = job.statements
            assert isinstance(negation, Negation), line
            self.assertIsNone(negation.statement, line)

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


class BackgroundRunTests(ShellSessionTestCase):
    """What a line with a "&" does in an interactive shell."""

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

    def test_bare_bang_as_a_job(self) -> None:
        self.assertRegex(self._run("! & echo $?"), rb"^\[1\] \d+\n0\n$")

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


class BackgroundJobWaitTests(ShellSessionTestCase):
    """A job that waits (a download, a sleep) does not hold the prompt: bash
    goes on with the next line at once and the job ends on its own."""

    def setUp(self) -> None:
        super().setUp()
        self.clock = task.Clock()
        patcher = patch.object(command, "reactor", self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_prompt_comes_back_before_the_job_ends(self) -> None:
        output = self._run("( sleep 20; echo late ) </dev/null >/dev/null 2>&1 &")
        self.assertRegex(output, rb"^\[1\] \d+\n$")
        self.assertTrue(self.tr.value().endswith(PROMPT))

    def test_next_line_runs_while_the_job_waits(self) -> None:
        self._run("( sleep 20 ) &")
        self.assertEqual(self._run("echo QZ9$((3+4))"), b"QZ97\n")
        self.assertEqual(self._run("echo $?"), b"0\n")

    def test_job_ending_prints_no_second_prompt(self) -> None:
        self._run("( sleep 20 ) &")
        self.tr.clear()
        self.clock.advance(20)
        self.assertEqual(self.tr.value(), b"")
        self.assertEqual(self._run("echo after"), b"after\n")

    def test_job_carries_on_after_it_waited(self) -> None:
        self._run("( sleep 20; echo job-done ) &")
        self.tr.clear()
        self.clock.advance(20)
        self.assertEqual(self.tr.value(), b"job-done\n")

    def test_foreground_command_waits_while_a_job_waits(self) -> None:
        # Both end in either order; each resumes its own shell.
        for first, second in ((5, 20), (20, 5)):
            self._run(f"( sleep {first}; echo job ) &")
            self.tr.clear()
            self.proto.lineReceived(f"sleep {second}; echo fg".encode())
            self.clock.advance(min(first, second))
            self.clock.advance(abs(first - second))
            # A job that ends later prints after the prompt, as in bash.
            self.assertIn(b"job\n", self.tr.value())
            self.assertIn(b"fg\n" + PROMPT, self.tr.value())
            self.assertEqual(self._run("echo ok"), b"ok\n")

    def test_job_keeps_the_environment_and_directory(self) -> None:
        self._run("cd /tmp; v=x")
        self._run('( sleep 1; echo "$v $PWD" ) &')
        self.tr.clear()
        self.clock.advance(1)
        self.assertEqual(self.tr.value(), b"x /tmp\n")

    def test_job_outlives_the_client(self) -> None:
        # The job keeps running and ends quietly once the client is gone.
        self._run("( sleep 20; touch /tmp/job-ran ) &")
        fs = self.proto.fs
        self.proto.connectionLost()
        self.clock.advance(20)
        self.assertTrue(fs.exists("/tmp/job-ran"))


class JobLimitTests(unittest.TestCase):
    """A job runs for a limited time after the connection has closed, a
    connection has a limited number of them, and what they write is stored."""

    def setUp(self) -> None:
        self.clock = task.Clock()
        self.downloads = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.downloads)
        for patcher in (
            patch.object(command, "reactor", self.clock),
            patch.object(server, "reactor", self.clock),
            patch.dict(os.environ, {"COWRIE_HONEYPOT_DOWNLOAD_PATH": self.downloads}),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.events, self.dispatched = capture_eventlog()
        self.server = server.CowrieServer(HoneyPotRealm())
        self.server.initFileSystem("/root")
        self.jobs = self.server.jobs
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(self.server))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)

    def run_line(self, line: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line.encode())
        output: bytes = self.tr.value()
        return output

    def disconnect(self) -> None:
        self.proto.connectionLost()
        self.server.logout(self.events)

    def stored(self) -> list[tuple[str, bytes]]:
        """Path and contents of each file reported so far."""
        files = []
        for event in events_of(self.dispatched, "cowrie.session.file_download"):
            with open(event["outfile"], "rb") as f:
                files.append((event["destfile"], f.read()))
        return files

    def test_job_is_ended_after_the_connection_closed(self) -> None:
        self.run_line("( sleep 100000; touch /tmp/late ) &")
        self.disconnect()
        self.clock.advance(self.jobs.linger - 1)
        self.assertEqual(len(self.jobs.running), 1)
        self.clock.advance(1)
        self.assertEqual(len(self.jobs.running), 0)
        self.assertEqual(self.clock.getDelayedCalls(), [])

    def test_job_of_a_telnet_login_is_ended_and_stored_too(self) -> None:
        transport = CowrieTelnetTransport()
        transport.startTime = time.time()
        transport.events = self.events
        session = HoneyPotTelnetSession(b"root", self.server)
        session.transport = transport  # type: ignore[assignment]
        transport.protocol = session
        self.proto = HoneyPotInteractiveProtocol(session)
        self.proto.makeConnection(self.tr)
        self.run_line("( sleep 20; echo late > /tmp/a ) & sleep 100000 &")

        self.proto.connectionLost()
        transport.connectionLost(connectionDone)

        self.clock.advance(20)
        self.assertEqual(len(self.jobs.running), 1)
        self.clock.advance(self.jobs.linger - 20)
        self.assertEqual(len(self.jobs.running), 0)
        self.assertEqual(self.clock.getDelayedCalls(), [])
        self.assertEqual(self.stored(), [("/tmp/a", b"late\n")])

    def test_job_is_not_ended_while_the_client_is_connected(self) -> None:
        self.run_line("( sleep 1000; echo done ) &")
        self.tr.clear()
        self.clock.advance(1000)
        self.assertEqual(self.tr.value(), b"done\n")

    def test_job_that_ends_in_time_leaves_no_timer(self) -> None:
        self.run_line("sleep 20 &")
        self.disconnect()
        self.clock.advance(20)
        self.assertEqual(self.clock.getDelayedCalls(), [])

    def test_number_of_jobs_is_limited(self) -> None:
        for _ in range(self.jobs.limit):
            self.assertRegex(self.run_line("sleep 1000 &"), rb"^\[\d+\] \d+\n")
        self.assertTrue(
            self.run_line("sleep 1000 & echo not-reached").startswith(
                b"-bash: fork: Resource temporarily unavailable\nroot@"
            )
        )
        self.assertTrue(self.run_line("echo $?").startswith(b"254\n"))
        self.clock.advance(1000)
        self.assertIn(b"after\n", self.run_line("echo after &"))

    def test_function_that_starts_itself_as_a_job_stops(self) -> None:
        self.run_line("f() { sleep 1000 & f & }; f")
        self.assertLessEqual(len(self.jobs.running), self.jobs.limit)
        self.assertIn(b"ok\n", self.run_line("echo ok"))

    def test_job_over_the_connections_limit_ends_with_the_session(self) -> None:
        self.run_line("( sleep 5; sleep 1000 ) &")
        with patch.object(self.server.cpu, "spent", return_value=True):
            self.clock.advance(5)
        self.assertEqual(len(self.jobs.running), 0)
        self.assertTrue(self.proto._process_ended)

    def test_files_are_reported_when_the_connection_closes(self) -> None:
        # Output plugins finish a session on session.closed.
        self.run_line("echo one > /tmp/a; sleep 20 &")
        self.disconnect()
        self.assertEqual(self.stored(), [("/tmp/a", b"one\n")])
        self.clock.advance(20)
        self.assertEqual(self.stored(), [("/tmp/a", b"one\n")])

    def test_files_a_job_writes_later_are_stored_when_it_ends(self) -> None:
        self.run_line("echo one > /tmp/a; echo same > /tmp/b")
        self.run_line("( sleep 20; cat /tmp/a > /tmp/c; echo two >> /tmp/a ) &")
        self.disconnect()
        self.clock.advance(20)
        self.assertEqual(
            sorted(self.stored()),
            [
                ("/tmp/a", b"one\n"),
                ("/tmp/a", b"one\ntwo\n"),
                ("/tmp/b", b"same\n"),
                ("/tmp/c", b"one\n"),
            ],
        )
        # Only the stored files are left, each under its hash.
        self.assertEqual({len(name) for name in os.listdir(self.downloads)}, {64})
