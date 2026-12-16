# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Tests for nohup and setsid. The expected output is what GNU coreutils 9.1
and util-linux 2.38.1 on Debian 12 print, with and without a terminal.
"""

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from twisted.internet.task import Clock

from cowrie.shell import command
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.eventcapture import events_of
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "
TRY_NOHUP = b"Try 'nohup --help' for more information.\n"
TRY_SETSID = b"Try 'setsid --help' for more information.\n"


class RunsCommandTests(unittest.TestCase):
    has_pty = True

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.has_pty = self.has_pty  # type: ignore[attr-defined]
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line + b"\n")
        out: bytes = self.tr.value()
        self.assertTrue(out.endswith(PROMPT), out)
        return out[: -len(PROMPT)]

    def check(self, cases: dict[bytes, bytes]) -> None:
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.run_line(line), expected)


class NohupTerminalTests(RunsCommandTests):
    """At a terminal nohup takes its streams away from it and says so."""

    def test_output_goes_to_nohup_out(self) -> None:
        self.assertEqual(
            self.run_line(b"nohup echo hello; echo status=$?"),
            b"nohup: ignoring input and appending output to 'nohup.out'\nstatus=0\n",
        )
        self.assertEqual(self.run_line(b"cat nohup.out"), b"hello\n")

    def test_output_is_appended(self) -> None:
        self.run_line(b"echo first > nohup.out; nohup echo second")
        self.assertEqual(self.run_line(b"cat nohup.out"), b"first\nsecond\n")

    def test_stderr_follows_stdout_and_status_is_the_commands(self) -> None:
        self.assertEqual(
            self.run_line(b'nohup sh -c "echo a; echo b >&2; exit 3"; echo status=$?'),
            b"nohup: ignoring input and appending output to 'nohup.out'\nstatus=3\n",
        )
        self.assertEqual(self.run_line(b"cat nohup.out"), b"a\nb\n")

    def test_messages_follow_the_streams(self) -> None:
        self.check(
            {
                b"nohup echo hello </dev/null": (
                    b"nohup: appending output to 'nohup.out'\n"
                ),
                b"echo x | nohup cat": b"nohup: appending output to 'nohup.out'\n",
                b"nohup echo hello >/tmp/o; cat /tmp/o": (
                    b"nohup: ignoring input and redirecting stderr to stdout\nhello\n"
                ),
                b"nohup echo hello >/tmp/o 2>&1; cat /tmp/o": (
                    b"nohup: ignoring input\nhello\n"
                ),
                b"nohup echo hello 2>/dev/null": b"",
                b"nohup -- echo hi": (
                    b"nohup: ignoring input and appending output to 'nohup.out'\n"
                ),
            }
        )

    def test_a_redirected_stdout_leaves_no_file(self) -> None:
        self.run_line(b"nohup echo hello >/tmp/o")
        self.assertFalse(self.proto.fs.exists("/root/nohup.out"))

    def test_failures(self) -> None:
        self.check(
            {
                b"nohup; echo status=$?": (
                    b"nohup: missing operand\n" + TRY_NOHUP + b"status=125\n"
                ),
                b"nohup -x echo; echo status=$?": (
                    b"nohup: invalid option -- 'x'\n" + TRY_NOHUP + b"status=125\n"
                ),
                b"nohup nosuchcommand; echo status=$?": (
                    b"nohup: ignoring input and appending output to 'nohup.out'\n"
                    b"nohup: failed to run command 'nosuchcommand': "
                    b"No such file or directory\nstatus=127\n"
                ),
            }
        )

    def test_help_and_version(self) -> None:
        self.assertTrue(
            self.run_line(b"nohup --help").startswith(
                b"Usage: nohup COMMAND [ARG]...\n  or:  nohup OPTION\n"
            )
        )
        self.assertTrue(
            self.run_line(b"nohup --version").startswith(b"nohup (GNU coreutils) 9.1\n")
        )


class NohupWithoutTerminalTests(RunsCommandTests):
    """Without a terminal nohup changes no stream and prints nothing: the
    form a client sends as one command, `chmod +x ./f; nohup ./f a b`."""

    has_pty = False

    def test_the_command_runs_and_nothing_else_is_printed(self) -> None:
        self.check(
            {
                b"nohup echo hello; echo status=$?": b"hello\nstatus=0\n",
                b'nohup sh -c "echo a; exit 3"; echo status=$?': b"a\nstatus=3\n",
                b"nohup echo x > /tmp/redir; cat /tmp/redir": b"x\n",
                b"echo x | nohup cat": b"x\n",
                b"nohup nosuchcommand; echo status=$?": (
                    b"nohup: failed to run command 'nosuchcommand': "
                    b"No such file or directory\nstatus=127\n"
                ),
            }
        )
        self.assertFalse(self.proto.fs.exists("/root/nohup.out"))


class SetsidTests(RunsCommandTests):
    def test_runs_the_command(self) -> None:
        self.check(
            {
                b"setsid echo hello; echo status=$?": b"hello\nstatus=0\n",
                b'setsid -w sh -c "echo a; exit 3"; echo status=$?': b"a\nstatus=3\n",
                # At a prompt setsid forks and does not wait, in a script it
                # does not fork unless told to.
                b'setsid sh -c "exit 3"; echo status=$?': b"status=0\n",
                b"sh -c 'setsid sh -c \"exit 3\"; echo status=$?'": b"status=3\n",
                b"sh -c 'setsid -f sh -c \"exit 3\"; echo status=$?'": b"status=0\n",
                b"echo x | setsid sh -c 'exit 4'; echo status=$?": b"status=4\n",
                b'setsid -w sh -c "exit 5"; echo status=$?': b"status=5\n",
                b"setsid -f echo x": b"x\n",
                b"setsid -- echo dd": b"dd\n",
                b"setsid echo -n x; echo": b"x\n",
                b"echo x | setsid cat": b"x\n",
                b"busybox setsid echo hello": b"hello\n",
            }
        )

    def test_runs_a_script_the_way_a_loader_starts_it(self) -> None:
        self.run_line(b"echo 'echo ran > /tmp/mark' > /tmp/.wi")
        self.assertEqual(
            self.run_line(
                b"[ -s /tmp/.wi ] && setsid sh /tmp/.wi </dev/null >/dev/null 2>&1; "
                b"cat /tmp/mark"
            ),
            b"ran\n",
        )

    def test_failures(self) -> None:
        self.check(
            {
                b"setsid; echo status=$?": (
                    b"setsid: no command specified\n" + TRY_SETSID + b"status=1\n"
                ),
                b"setsid -x; echo status=$?": (
                    b"setsid: invalid option -- 'x'\n" + TRY_SETSID + b"status=1\n"
                ),
                b"setsid --bogus; echo status=$?": (
                    b"setsid: unrecognized option '--bogus'\n"
                    + TRY_SETSID
                    + b"status=1\n"
                ),
                b"setsid nosuchcommand arg; echo status=$?": (
                    b"setsid: failed to execute nosuchcommand: "
                    b"No such file or directory\nstatus=0\n"
                ),
                b"setsid -w /nonexistent; echo status=$?": (
                    b"setsid: failed to execute /nonexistent: "
                    b"No such file or directory\nstatus=127\n"
                ),
            }
        )

    def test_missing_command_is_reported_as_failed(self) -> None:
        for line in (b"setsid nosuch a", b"setsid -w nosuch a", b"nohup nosuch a"):
            with self.subTest(line=line):
                self.tr.dispatchedEvents.clear()
                self.run_line(line)
                failed = events_of(self.tr.dispatchedEvents, "cowrie.command.failed")
                self.assertEqual([event["input"] for event in failed], ["nosuch a"])

    def test_prompt_is_back_while_the_command_runs(self) -> None:
        with patch.object(command, "reactor", Clock()) as clock:
            self.assertEqual(
                self.run_line(b"setsid sh -c 'sleep 5; echo late'; echo next"),
                b"next\n",
            )
            self.tr.clear()
            clock.advance(5)
            self.assertEqual(self.tr.value(), b"late\n")

    def test_help_and_version(self) -> None:
        self.assertTrue(
            self.run_line(b"setsid --help").startswith(
                b"\nUsage:\n setsid [options] <program> [arguments ...]\n"
            )
        )
        self.assertEqual(
            self.run_line(b"setsid -V"), b"setsid from util-linux 2.38.1\n"
        )
        self.assertEqual(
            self.run_line(b"setsid -h; echo status=$?")[-9:], b"status=0\n"
        )
