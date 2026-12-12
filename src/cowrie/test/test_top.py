# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: top -bn1 must print the summary and task lines of procps-ng 4.0.2
# ABOUTME: and agree with ps, free and uptime about the emulated machine.

from __future__ import annotations

import os
import re
import unittest

from cowrie.commands import top
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "

PROCESSES = [
    {"PID": 1, "USER": "root", "STAT": "Ss", "VSZ": 180281344, "RSS": 4587520,
     "CPU": 0.0, "MEM": 0.89, "TIME": 0.48,
     "COMMAND": "/lib/systemd/systemd --system --deserialize 20"},
    {"PID": 2, "USER": "root", "STAT": "S<", "VSZ": 0, "RSS": 0, "CPU": 0.0,
     "MEM": 0.0, "TIME": 0.0, "COMMAND": "[kthreadd]"},
    {"PID": 812, "USER": "www-data", "STAT": "S", "VSZ": 93704192, "RSS": 3760128,
     "CPU": 1.5, "MEM": 0.73, "TIME": 0.29, "COMMAND": "nginx: worker process"},
]  # fmt: skip

TASK = re.compile(
    r" {0,6}\d+ \S{1,8} +(20|0|39|rt) +-?\d+ +\S+ +\S+ +\S+ [RSDIZT] +\d+\.\d +\d+\.\d"
    r" +\d+:\d\d\.\d\d \S.*"
)


class TopTests(unittest.TestCase):
    def setUp(self) -> None:
        server = FakeServer()
        server.process = PROCESSES
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(server))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.addCleanup(self.proto.connectionLost)

    def run_line(self, line: str) -> str:
        self.tr.clear()
        self.proto.lineReceived(line.encode())
        output: bytes = self.tr.value()
        self.assertTrue(output.endswith(PROMPT), output)
        return output.removesuffix(PROMPT).decode()

    def test_summary_lines(self) -> None:
        lines = self.run_line("LC_ALL=C top -bn1").split("\n")
        self.assertRegex(
            lines[0],
            r"^top - \d\d:\d\d:\d\d up .+,  1 user,  load average: 0\.00, 0\.00, 0\.00$",
        )
        self.assertEqual(
            lines[1],
            "Tasks:   6 total,   1 running,   5 sleeping,   0 stopped,   0 zombie",
        )
        self.assertTrue(lines[2].startswith("%Cpu(s):  0.0 us,"), lines[2])
        self.assertRegex(lines[3], r"^MiB Mem : +\d+\.\d total, +\d+\.\d free,")
        self.assertRegex(lines[4], r"^MiB Swap: +\d+\.\d total, .* avail Mem $")
        self.assertEqual(lines[5], "")
        self.assertEqual(lines[6], top.HEADER)

    def test_task_lines(self) -> None:
        lines = self.run_line("top -bn1").split("\n")[7:-1]
        self.assertEqual(len(lines), 6)
        for line in lines:
            assert TASK.fullmatch(line), line
            self.assertLessEqual(len(line), top.WIDTH)
        # the busiest task first, the rest in PID order
        self.assertEqual(
            lines[0],
            "    812 www-data  20   0   91508   3672   2754 S   1.5   0.7   0:29.00 nginx",
        )
        self.assertEqual(
            lines[1],
            "      1 root      20   0  176056   4480   3360 S   0.0   0.9   0:48.00 systemd",
        )
        self.assertEqual(
            lines[2],
            "      2 root       0 -20       0      0      0 S   0.0   0.0   0:00.00 kthreadd",
        )

    def test_time_has_no_more_than_59_seconds(self) -> None:
        # The shipped process list holds a TIME of 5.91 for mysqld.
        self.proto.user.server.process = [{**PROCESSES[0], "TIME": 5.91}]
        line = self.run_line("top -bn1 -p 1").split("\n")[7]
        self.assertEqual(line.split()[-2], "5:59.00")

    def test_lists_this_session(self) -> None:
        names = [
            line.split()[-1] for line in self.run_line("top -bn1").split("\n")[7:-1]
        ]
        self.assertEqual(names[-3:], ["sshd", "bash", "top"])
        shell_pid = self.run_line("echo $$").strip()
        self.assertIn(f"{shell_pid} root", self.run_line("top -bn1 | grep bash"))

    def test_command_lines_are_cut_to_the_width(self) -> None:
        line = self.run_line("top -bn1 -c | grep lib").rstrip("\n")
        self.assertEqual(len(line), top.WIDTH)
        self.assertTrue(line.endswith("/lib/sy+"), line)

    def test_only_one_pid(self) -> None:
        lines = self.run_line("top -bn1 -p 1").split("\n")
        self.assertTrue(lines[1].startswith("Tasks:   1 total,   0 running"), lines[1])
        self.assertEqual(len(lines[7:-1]), 1)

    def test_agrees_with_free(self) -> None:
        free = self.run_line("free -m").split("\n")[1].split()
        mem = self.run_line("top -bn1 | grep 'MiB Mem'")
        self.assertIn(f" {free[1]}.", mem)
        self.assertIn(f" {free[2]}.", mem)

    def test_version_and_help(self) -> None:
        self.assertEqual(self.run_line("top -V"), "top from procps-ng 4.0.2\n")
        self.assertTrue(self.run_line("top -h").startswith("\nUsage:\n top [options]"))

    def test_option_errors(self) -> None:
        self.assertEqual(
            self.run_line("top -bn1 -z; echo $?"), "top: invalid option -- 'z'\n1\n"
        )
        self.assertEqual(
            self.run_line("top -bn; echo $?"),
            "top: option requires an argument -- 'n'\n1\n",
        )

    def test_negative_delay(self) -> None:
        self.assertEqual(
            self.run_line("top -bn1 -d -1; echo $?"),
            "top: -d requires positive argument\n1\n",
        )
        self.assertEqual(
            self.run_line("top -bn2 -d nan; echo $?"),
            "top: -d requires positive argument\n1\n",
        )

    def test_iterations_that_are_no_number(self) -> None:
        # "²" counts as a digit and a number of 5000 digits is too long to
        # convert, yet neither is a number of frames.
        for value in ("²", "9" * 5000):
            self.assertEqual(
                self.run_line(f"top -bn {value}; echo $?"),
                f"top: bad iterations argument '{value}'\n1\n",
            )

    def test_without_the_process_list(self) -> None:
        self.proto.user.server.process = None
        names = [
            line.split()[-1] for line in self.run_line("top -bn1").split("\n")[7:-1]
        ]
        self.assertEqual(names[:2], ["init", "kthreadd"])


class CommNameTests(unittest.TestCase):
    def test_names(self) -> None:
        for command, name in (
            ("/usr/sbin/sshd: root@pts/0", "sshd"),
            ("[kworker/0:0H]", "kworker/0:0H"),
            ("-bash", "bash"),
            ("nginx: worker process", "nginx"),
            ("init [2]", "init"),
        ):
            self.assertEqual(top.comm_of(command), name)
