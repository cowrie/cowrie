# SPDX-FileCopyrightText: 2026 Dhyey Patel
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: uptime takes the options procps-ng 4.0.2 (Debian 12) takes:
# ABOUTME: -p/--pretty, -s/--since, -h/--help and -V/--version.

from __future__ import annotations

import os
import time
import unittest

from cowrie.commands.uptime import pretty_uptime
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "

USAGE = (
    "\nUsage:\n"
    " uptime [options]\n"
    "\n"
    "Options:\n"
    " -p, --pretty   show uptime in pretty format\n"
    " -h, --help     display this help and exit\n"
    " -s, --since    system up since\n"
    " -V, --version  output version information and exit\n"
    "\n"
    "For more details see uptime(1).\n"
)


class PrettyUptimeTests(unittest.TestCase):
    def test_pretty_units(self) -> None:
        minute = 60
        hour = 60 * minute
        day = 24 * hour
        cases = [
            (0, "up 0 minutes"),
            (59, "up 0 minutes"),
            (minute, "up 1 minute"),
            (2 * minute, "up 2 minutes"),
            (hour, "up 1 hour"),
            (hour + minute, "up 1 hour, 1 minute"),
            (2 * day + 3 * hour + 4 * minute, "up 2 days, 3 hours, 4 minutes"),
            (14 * day + 5 * minute, "up 2 weeks, 5 minutes"),
            (365 * day, "up 1 year"),
            (400 * day, "up 1 year, 5 weeks"),
        ]
        for seconds, expected in cases:
            with self.subTest(seconds=seconds):
                self.assertEqual(pretty_uptime(seconds), expected)


class UptimeCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.addCleanup(self.proto.connectionLost)

    def run_line(self, line: str) -> str:
        self.tr.clear()
        self.proto.lineReceived(line.encode())
        output: bytes = self.tr.value()
        self.assertTrue(output.endswith(PROMPT), output)
        return output.removesuffix(PROMPT).decode()

    def test_plain_uptime(self) -> None:
        self.assertRegex(
            self.run_line("uptime"),
            r"^\d\d:\d\d:\d\d  up .+,  1 user,  load average: 0\.00, 0\.00, 0\.00\n$",
        )

    def test_pretty(self) -> None:
        for line in ("uptime -p", "uptime --pretty", "uptime --pre"):
            with self.subTest(line=line):
                self.assertRegex(
                    self.run_line(line),
                    r"^up (\d+ (year|week|day|hour|minute)s?, )*\d+ minutes?\n$"
                    r"|^up \d+ (years?|weeks?|days?|hours?)\n$",
                )

    def test_since_is_boot_time(self) -> None:
        expected = time.strftime(
            "%Y-%m-%d %H:%M:%S", time.localtime(self.proto.boot_time())
        )
        self.assertEqual(self.run_line("uptime -s"), expected + "\n")
        self.assertEqual(self.run_line("uptime --since"), expected + "\n")

    def test_since_wins_over_pretty_in_either_order(self) -> None:
        since = self.run_line("uptime -s")
        self.assertEqual(self.run_line("uptime -ps"), since)
        self.assertEqual(self.run_line("uptime -sp"), since)

    def test_help_and_version(self) -> None:
        self.assertEqual(self.run_line("uptime -h"), USAGE)
        self.assertEqual(self.run_line("uptime --help"), USAGE)
        self.assertEqual(self.run_line("uptime -V"), "uptime from procps-ng 4.0.2\n")
        self.assertEqual(
            self.run_line("uptime --version"), "uptime from procps-ng 4.0.2\n"
        )

    def test_invalid_option_and_operand_fail(self) -> None:
        self.assertEqual(
            self.run_line("uptime -x; echo $?"),
            "uptime: invalid option -- 'x'\n" + USAGE + "1\n",
        )
        self.assertEqual(
            self.run_line("uptime --unknown; echo $?"),
            "uptime: unrecognized option '--unknown'\n" + USAGE + "1\n",
        )
        self.assertEqual(self.run_line("uptime extra; echo $?"), USAGE + "1\n")
        self.assertEqual(self.run_line("uptime -p extra; echo $?"), USAGE + "1\n")

    def test_option_argument_is_rejected(self) -> None:
        self.assertEqual(
            self.run_line("uptime --pretty=x; echo $?"),
            "uptime: option '--pretty' doesn't allow an argument\n" + USAGE + "1\n",
        )


if __name__ == "__main__":
    unittest.main()
