# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: /proc/loadavg and the names below /proc/sys/kernel must agree with
# ABOUTME: uptime, uname and hostname.

from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase


class ProcKernelTests(ShellSessionTestCase):
    def test_loadavg(self) -> None:
        output = self._run("cat /proc/loadavg")
        self.assertRegex(output, rb"^0\.00 0\.00 0\.00 1/\d+ \d+\n$")
        self.assertEqual(int(output.split()[4]), self.proto.last_pid)
        self.assertIn(b"load average: 0.00, 0.00, 0.00", self._run("uptime"))

    def test_names_agree_with_uname(self) -> None:
        for name, option in (("ostype", "-s"), ("osrelease", "-r"), ("version", "-v")):
            with self.subTest(name=name):
                output = self._run(f"cat /proc/sys/kernel/{name}")
                self.assertEqual(output, self._run(f"uname {option}"))
                self.assertGreater(len(output), 2)

    def test_hostname_follows_the_command(self) -> None:
        self.assertEqual(self._run("cat /proc/sys/kernel/hostname"), b"unitTest\n")
        self.proto.hostname = "changed"
        self.assertIn(b"changed\n", self._run("cat /proc/sys/kernel/hostname"))

    def test_listed(self) -> None:
        self.assertEqual(
            self._run("ls /proc/sys/kernel").split(),
            [b"hostname", b"osrelease", b"ostype", b"version"],
        )
