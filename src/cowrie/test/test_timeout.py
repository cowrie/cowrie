# SPDX-FileCopyrightText: 2026 MobsLInep
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Tests for timeout. The expected output is what GNU coreutils 9.1 on Debian 12
prints.
"""

from __future__ import annotations

from unittest.mock import patch

from twisted.internet.protocol import connectionDone
from twisted.internet.task import Clock

from cowrie.test.shell_session import PROMPT, ShellSessionTestCase
from cowrie.test.test_exec_shell_stdin import start_exec_session

TRY = "Try 'timeout --help' for more information.\n"


class TimeoutTestCase(ShellSessionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.clock = Clock()
        patcher = patch("cowrie.shell.command.reactor", self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)

    def check(self, line: str, output: str, status: int) -> None:
        """What a line prints that ends without waiting, and its status."""
        with self.subTest(line=line):
            self.assertEqual(
                self._run(f"{line}; echo $?").decode(), f"{output}{status}\n"
            )
            self.assertEqual(self.clock.getDelayedCalls(), [])

    def check_after(self, line: str, seconds: float, output: str, status: int) -> None:
        """The same for a line that ends after ``seconds`` and not before."""
        with self.subTest(line=line):
            self.assertEqual(self._run(f"{line}; echo $?"), b"")
            self.clock.advance(seconds - 0.01)
            self.assertEqual(self.tr.value(), b"")
            self.clock.advance(0.02)
            self.assertEqual(
                self.tr.value().decode(), f"{output}{status}\n{PROMPT.decode()}"
            )
            self.assertEqual(self.clock.getDelayedCalls(), [])


class TimeoutFinishedTests(TimeoutTestCase):
    """The command ends before its time is up."""

    def test_command_runs(self) -> None:
        self.check("timeout 5 echo hi", "hi\n", 0)
        self.check("/usr/bin/timeout 5 echo hi", "hi\n", 0)
        self.check("timeout 0 echo hi", "hi\n", 0)
        self.check("timeout 5 echo -n foo", "foo", 0)
        self.check("timeout 5 echo --foo", "--foo\n", 0)

    def test_stdin_reaches_the_command(self) -> None:
        self.check("echo abc | timeout 5 cat", "abc\n", 0)

    def test_redirection(self) -> None:
        self.check("timeout 5 echo hi > /tmp/t; cat /tmp/t", "hi\n", 0)

    def test_status_of_the_command(self) -> None:
        self.check("timeout 5 sh -c 'exit 7'", "", 7)
        self.check("timeout 5 false", "", 1)
        self.check_after("timeout 5 sleep 1", 1, "", 0)

    def test_status_of_a_shell_that_waited(self) -> None:
        self.check_after("timeout 5 sh -c 'sleep 1; echo x; exit 7'", 1, "x\n", 7)
        self.check_after("timeout 5 sh -c 'sleep 1; false'", 1, "", 1)

    def test_options(self) -> None:
        for options in (
            "-k 1",
            "-k1",
            "--kill-after=1",
            "-vk1",
            "-sKILL",
            "--signal=hup",
            "-s SIGINT",
            "-s 9",
            "--foreground",
            "--pre",
            "--",
        ):
            self.check(f"timeout {options} 5 echo hi", "hi\n", 0)

    def test_durations(self) -> None:
        for duration in (
            ".5",
            "5.",
            "1e-1",
            "0.5s",
            "1m",
            "1h",
            "0.1d",
            "inf",
            "INF",
            "+5",
            "+inf",
        ):
            self.check(f"timeout {duration} echo hi", "hi\n", 0)


class TimeoutExpiredTests(TimeoutTestCase):
    """The time is up before the command ends."""

    def test_status(self) -> None:
        self.check_after("timeout 1 sleep 5", 1, "", 124)
        self.check_after("timeout -s INT 1 sleep 5", 1, "", 124)
        self.check_after("timeout --preserve-status 1 sleep 5", 1, "", 143)
        self.check_after("timeout --preserve-status -s INT 1 sleep 5", 1, "", 130)

    def test_kill(self) -> None:
        self.check_after("timeout -s KILL 1 sleep 5", 1, "Killed\n", 137)
        self.check_after("timeout -sKILL 1 sleep 5", 1, "Killed\n", 137)

    def test_signal_zero_does_nothing(self) -> None:
        """The command runs to its end, and only then is it 124."""
        for signal in ("0", "EXIT", "SIGEXIT", "exit"):
            self.check(f"timeout -s {signal} 5 echo hi", "hi\n", 0)
            self.check_after(f"timeout -s {signal} 1 sleep 3", 3, "", 124)
        self.check_after("timeout -s 0 1 sh -c 'sleep 3; echo end'", 3, "end\n", 124)
        self.check_after(
            "timeout --preserve-status -s 0 1 sh -c 'sleep 3; exit 3'", 3, "", 3
        )

    def test_kill_after_signal_zero(self) -> None:
        self._run("timeout -s 0 -k 1 1 sleep 5; echo $?")
        self.clock.advance(1)
        self.assertEqual(self.tr.value(), b"")
        self.clock.advance(1)
        self.assertEqual(self.tr.value(), b"Killed\n137\n" + PROMPT)
        self.assertEqual(self.clock.getDelayedCalls(), [])

    def test_verbose(self) -> None:
        self.check_after(
            "timeout -v 1 sleep 5",
            1,
            "timeout: sending signal TERM to command 'sleep'\n",
            124,
        )

    def test_suffixes(self) -> None:
        self.check_after("timeout 1m sleep 100", 60, "", 124)

    def test_shell_does_not_run_on(self) -> None:
        self.check_after("timeout 1 sh -c 'sleep 5; echo x'", 1, "", 124)
        self.check_after("timeout 1 sh -c 'sleep 5 | cat; echo x'", 1, "", 124)
        self.check_after("timeout 1 sh -c '(sleep 5; echo x); echo y'", 1, "", 124)
        self.check_after("timeout 3 sh -c 'sleep 2; sleep 2; echo x'", 3, "", 124)

    def test_nested(self) -> None:
        self.check_after("timeout 1 timeout 5 sleep 9", 1, "", 124)
        self.check_after("timeout 5 timeout 1 sleep 9", 1, "", 124)

    def test_in_a_pipeline_and_a_substitution(self) -> None:
        self.check_after("timeout 1 sleep 5 | cat", 1, "", 0)
        self.check_after("echo a$(timeout 1 sleep 5)", 1, "a\n", 0)

    def test_the_next_command_is_left_alone(self) -> None:
        """A substitution that waits starts the next command from within
        timeout's own start()."""
        self.assertEqual(self._run("timeout 1 echo $(sleep 1)a; sleep 9; echo $?"), b"")
        self.clock.advance(1)
        self.assertEqual(self.tr.value(), b"a\n")
        self.clock.advance(5)
        self.assertEqual(self.tr.value(), b"a\n")
        self.clock.advance(5)
        self.assertEqual(self.tr.value(), b"a\n0\n" + PROMPT)


class TimeoutInterruptedTests(TimeoutTestCase):
    def test_ctrl_c(self) -> None:
        self._run("timeout 5 sleep 9")
        self.proto.handle_CTRL_C()
        self.assertEqual(self.tr.value(), b"^C\n" + PROMPT)
        self.assertEqual(self.clock.getDelayedCalls(), [])

    def test_disconnect(self) -> None:
        for line in ("timeout 5 sleep 9", "timeout 5 sh -c 'sleep 9; echo x'"):
            with self.subTest(line=line):
                self.setUp()
                self._run(line)
                self.proto.connectionLost()
                self.assertEqual(self.clock.getDelayedCalls(), [])

    def test_terminal_stays_the_stdin(self) -> None:
        """cat reads the terminal rather than an empty stdin."""
        self.assertEqual(self._run("timeout 5 cat"), b"")
        self.assertEqual(len(self.clock.getDelayedCalls()), 1)
        self.clock.advance(6)
        self.assertEqual(self.tr.value(), PROMPT)


class TimeoutFailureTests(TimeoutTestCase):
    """timeout itself fails."""

    def test_no_such_command(self) -> None:
        for name in ("nosuch", "./nosuch", "cd", "exit"):
            self.check(
                f"timeout 5 {name}",
                f"timeout: failed to run command '{name}': No such file or directory\n",
                127,
            )

    def test_missing_operands(self) -> None:
        self.check("timeout", TRY, 125)
        self.check("timeout 5", TRY, 125)

    def test_invalid_durations(self) -> None:
        for duration in ("abc", "5S", "nan", "1_0", ".", "1x", "+", "++1", "infin"):
            message = f"timeout: invalid time interval '{duration}'\n{TRY}"
            self.check(f"timeout {duration} ls", message, 125)
            self.check(f"timeout -k {duration} 5 ls", message, 125)

    def test_invalid_signals(self) -> None:
        for signal in ("FOO", "99"):
            self.check(
                f"timeout -s {signal} 5 ls",
                f"timeout: '{signal}': invalid signal\n{TRY}",
                125,
            )

    def test_invalid_options(self) -> None:
        for args, message in {
            "--foo 5 ls": "unrecognized option '--foo'",
            "-x 5 ls": "invalid option -- 'x'",
            "-1 ls": "invalid option -- '1'",
            "-k": "option requires an argument -- 'k'",
            "--signal": "option '--signal' requires an argument",
            "--verb=1 5 ls": "option '--verbose' doesn't allow an argument",
        }.items():
            self.check(f"timeout {args}", f"timeout: {message}\n{TRY}", 125)

    def test_help_and_version(self) -> None:
        self.assertTrue(
            self._run("timeout --help").startswith(b"Usage: timeout [OPTION] DURATION")
        )
        self.assertTrue(
            self._run("timeout --version").startswith(b"timeout (GNU coreutils) 9.1\n")
        )


class TimeoutExecTests(TimeoutTestCase):
    """timeout as the command of an SSH exec request."""

    def check_exec(
        self, line: bytes, stdin: bytes, seconds: float, output: bytes, status: int
    ) -> None:
        channel, out, ended = start_exec_session(line)
        self.addCleanup(channel.connectionLost, connectionDone)
        channel.dataReceived(stdin)
        self.clock.advance(seconds)
        self.assertEqual(bytes(out), output)
        self.assertEqual(ended, {"code": status})

    def test_status_reaches_the_client(self) -> None:
        self.check_exec(b"timeout 5 echo hi", b"", 0, b"hi\n", 0)
        self.check_exec(b"timeout 1 sh -c 'sleep 5; echo x'", b"", 6, b"", 124)

    def test_kill_is_not_reported(self) -> None:
        """Only an interactive bash prints "Killed" here."""
        self.check_exec(b"timeout -s KILL 1 sleep 5", b"", 1, b"", 137)

    def test_shell_reads_the_channel(self) -> None:
        """As in: ssh host 'timeout 5 sh' < script"""
        script = b"echo one\necho two\n"
        self.check_exec(b"timeout 5 sh", script + b"exit 3\n", 0, b"one\ntwo\n", 3)
        self.check_exec(b"timeout 5 sh", script, 5, b"one\ntwo\n", 124)
