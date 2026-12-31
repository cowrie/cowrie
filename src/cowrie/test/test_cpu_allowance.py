# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the CPU time a connection may spend running shell commands.
# ABOUTME: A connection that uses up its allowance is ended before its next command.

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from twisted.logger import capturedLogs

from cowrie.shell import avatar, telnet
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.shell.server import CpuAllowance
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


@mock.patch.object(CpuAllowance, "limit", 5.0)
class CpuAllowanceTests(unittest.TestCase):
    """Driven by two hand-set clocks: CPU seconds used and seconds passed."""

    def setUp(self) -> None:
        self.cpu = 0.0
        self.wall = 0.0

    def allowance(self) -> CpuAllowance:
        return CpuAllowance(cpu_clock=lambda: self.cpu, wall_clock=lambda: self.wall)

    def test_new_allowance_is_not_spent(self) -> None:
        self.assertFalse(self.allowance().spent())

    def test_cpu_used_while_charged_spends_it(self) -> None:
        allowance = self.allowance()
        with allowance.charged():
            self.cpu += 6
        self.assertTrue(allowance.spent())

    def test_cpu_under_the_limit_does_not_spend_it(self) -> None:
        allowance = self.allowance()
        with allowance.charged():
            self.cpu += 4
        self.assertFalse(allowance.spent())

    def test_spending_shows_before_the_charged_block_ends(self) -> None:
        allowance = self.allowance()
        with allowance.charged():
            self.cpu += 6
            self.assertTrue(allowance.spent())

    def test_cpu_used_outside_a_charged_block_is_free(self) -> None:
        allowance = self.allowance()
        self.cpu += 100
        self.assertFalse(allowance.spent())

    def test_nested_charged_blocks_count_the_time_once(self) -> None:
        allowance = self.allowance()
        with allowance.charged(), allowance.charged():
            self.cpu += 3
        self.assertFalse(allowance.spent())
        with allowance.charged():
            self.cpu += 3
        self.assertTrue(allowance.spent())

    def test_waiting_costs_nothing(self) -> None:
        allowance = self.allowance()
        with allowance.charged():
            self.wall += 3600
        self.assertFalse(allowance.spent())

    def test_allowance_refills_as_time_passes(self) -> None:
        allowance = self.allowance()
        with allowance.charged():
            self.cpu += 6
        self.assertTrue(allowance.spent())
        self.wall += 2 / CpuAllowance.refill_rate
        self.assertFalse(allowance.spent())

    def test_refill_stops_at_the_limit(self) -> None:
        allowance = self.allowance()
        self.wall += 1_000_000
        with allowance.charged():
            self.cpu += 6
        self.assertTrue(allowance.spent())

    def test_used_totals_the_charged_cpu_time(self) -> None:
        allowance = self.allowance()
        with allowance.charged():
            self.cpu += 2
        self.cpu += 100
        self.wall += 1000
        with allowance.charged():
            self.cpu += 1.5
        self.assertEqual(allowance.used, 3.5)

    def test_limit_of_zero_is_never_spent(self) -> None:
        with mock.patch.object(CpuAllowance, "limit", 0.0):
            allowance = self.allowance()
            with allowance.charged():
                self.cpu += 1_000_000
            self.assertFalse(allowance.spent())


class SessionCpuLimitTests(unittest.TestCase):
    def connect(self) -> None:
        self.server = FakeServer()
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(self.server))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()
        self.addCleanup(self.proto.connectionLost)
        patcher = mock.patch.object(
            self.proto, "end_process", wraps=self.proto.end_process
        )
        self.end_process = patcher.start()
        self.addCleanup(patcher.stop)

    def test_command_runs_within_the_allowance(self) -> None:
        self.connect()
        self.proto.lineReceived(b"echo hello\n")
        self.assertEqual(self.tr.value(), b"hello\n" + PROMPT)
        self.end_process.assert_not_called()

    def test_spent_allowance_ends_the_session_instead_of_running(self) -> None:
        self.connect()
        self.server.cpu.available = -1.0
        self.proto.lineReceived(b"echo hello\n")
        self.assertNotIn(b"hello", self.tr.value())
        self.end_process.assert_called_once_with(137)

    @mock.patch.object(CpuAllowance, "limit", 0.01)
    def test_loop_stops_when_the_allowance_runs_out(self) -> None:
        """A thousand commands use far more than 0.01 s of CPU, so the
        session ends inside the loop and never reaches the last command."""
        self.connect()
        self.proto.lineReceived(
            b"while true; do echo x > /dev/null; done; echo reached\n"
        )
        self.assertNotIn(b"reached", self.tr.value())
        self.end_process.assert_called_once_with(137)

    @mock.patch.object(CpuAllowance, "limit", 0.01)
    def test_assignment_only_loop_stops_when_the_allowance_runs_out(self) -> None:
        """Assignments start no command, so a loop of only assignments must
        still be checked against the allowance as it runs."""
        self.connect()
        self.proto.lineReceived(
            b"for i in 1 2 3 4 5 6 7 8 9 10; do while j=1; do k=2; done; done\n"
        )
        self.end_process.assert_called_once_with(137)

    def test_spent_allowance_ends_the_session_inside_an_open_construct(
        self,
    ) -> None:
        """No command starts while an if is open, but every new line parses
        the whole construct again, so the allowance is checked per line."""
        self.connect()
        self.proto.lineReceived(b"if true; then\n")
        self.tr.clear()
        self.server.cpu.available = -1.0
        self.proto.lineReceived(b":\n")
        self.assertNotIn(b"> ", self.tr.value())
        self.end_process.assert_called_once_with(137)

    def test_channels_of_one_connection_share_the_allowance(self) -> None:
        self.connect()
        self.server.cpu.available = -1.0
        second = HoneyPotInteractiveProtocol(FakeAvatar(self.server))
        transport = FakeTransport("", "31337")
        second.makeConnection(transport)
        self.addCleanup(second.connectionLost)
        transport.clear()
        second.lineReceived(b"echo hello\n")
        self.assertNotIn(b"hello", transport.value())


class LogoutReportTests(unittest.TestCase):
    """The log line written when a connection ends says how much CPU time it
    used, for SSH and for Telnet."""

    def logged_cpu(
        self, user: avatar.CowrieUser | telnet.HoneyPotTelnetSession
    ) -> float:
        with capturedLogs() as events:
            user.logout()
        (cpu,) = [event["cpu"] for event in events if "cpu" in event]
        return float(cpu)

    def test_ssh_logout_reports_cpu_used(self) -> None:
        server = FakeServer()
        server.cpu.used = 1.25
        user = avatar.CowrieUser(b"root", server)  # type: ignore[arg-type]
        with mock.patch.object(server, "logout", create=True):
            self.assertEqual(self.logged_cpu(user), 1.25)

    def test_telnet_logout_reports_cpu_used(self) -> None:
        server = FakeServer()
        server.cpu.used = 2.5
        user = telnet.HoneyPotTelnetSession(b"root", server)
        self.assertEqual(self.logged_cpu(user), 2.5)


if __name__ == "__main__":
    unittest.main()
