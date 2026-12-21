# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: /proc/net/tcp must list the sockets netstat shows, in the kernel's
# ABOUTME: format, and /proc/1/comm must name the process ps lists as PID 1.

from __future__ import annotations

import re

from cowrie.shell import procfs
from cowrie.test.shell_session import PROMPT, ShellSessionTestCase

HEADER = (
    b"  sl  local_address rem_address   st tx_queue rx_queue tr tm->when "
    b"retrnsmt   uid  timeout inode"
)

# sl: local rem st tx:rx tr:when retrnsmt uid timeout inode ref pointer + 5 more
SOCKET = re.compile(
    rb" {3}\d: [0-9A-F]{8}:[0-9A-F]{4} [0-9A-F]{8}:[0-9A-F]{4} [0-9A-F]{2} "
    rb"[0-9A-F]{8}:[0-9A-F]{8} [0-9A-F]{2}:[0-9A-F]{8} [0-9A-F]{8} "
    rb" {4}0 {8}0 \d+ \d [0-9a-f]{16} \d+ \d+ \d+ \d+ -?\d+ *"
)


class ShellTestCase(ShellSessionTestCase):
    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line + b"\n")
        output: bytes = self.tr.value()
        assert output.endswith(PROMPT), output
        return output[: -len(PROMPT)]


class ProcNetTcpTests(ShellTestCase):
    def test_every_line_has_the_kernels_width(self) -> None:
        lines = self.run_line(b"cat /proc/net/tcp").split(b"\n")
        self.assertEqual(lines.pop(), b"")
        self.assertEqual(lines[0].rstrip(), HEADER)
        self.assertEqual({len(line) for line in lines}, {procfs.TCP_LINE_WIDTH})
        for line in lines[1:]:
            assert SOCKET.fullmatch(line), line

    def test_lists_the_listener_and_this_connection(self) -> None:
        lines = self.run_line(b"cat /proc/net/tcp").splitlines()
        self.assertEqual(len(lines), 3)
        listener, connection = lines[1].split(), lines[2].split()
        self.assertEqual(listener[1:4], [b"00000000:0016", b"00000000:0000", b"0A"])
        local = procfs.hex_address(self.proto.kippoIP)
        remote = procfs.hex_address(self.proto.clientIP)
        assert local is not None
        assert remote is not None
        self.assertEqual(
            connection[1:4],
            [
                local.encode() + b":0016",
                remote.encode() + b":%04X" % self.proto.realClientPort,
                b"01",
            ],
        )

    def test_agrees_with_netstat(self) -> None:
        netstat = self.run_line(b"netstat -ant").decode()
        self.assertIn(f"{self.proto.kippoIP}:22", netstat)
        self.assertIn(f"{self.proto.clientIP}:{self.proto.realClientPort}", netstat)

    def test_sockets_keep_their_inode(self) -> None:
        first = self.run_line(b"cat /proc/net/tcp")
        self.assertEqual(self.run_line(b"cat /proc/net/tcp"), first)

    def test_line_count_and_existence(self) -> None:
        self.assertEqual(self.run_line(b"wc -l </proc/net/tcp"), b"3\n")
        self.assertEqual(
            self.run_line(b"ls /proc/net/tcp>/dev/null&&echo found"), b"found\n"
        )
        self.assertEqual(self.run_line(b"cat /proc/self/net/tcp | wc -l"), b"3\n")

    def test_address_as_a_little_endian_word(self) -> None:
        self.assertEqual(procfs.hex_address("127.0.0.1"), "0100007F")
        self.assertEqual(procfs.hex_address("10.0.2.15"), "0F02000A")
        self.assertIsNone(procfs.hex_address("2001:db8::1"))

    def test_ipv6_client_is_not_listed_as_ipv4(self) -> None:
        self.proto.clientIP = "2001:db8::1"
        self.assertEqual(self.run_line(b"wc -l </proc/net/tcp"), b"2\n")


class InitCommTests(ShellTestCase):
    def test_names_the_default_pid_1_of_ps(self) -> None:
        self.assertEqual(self.run_line(b"cat /proc/1/comm"), b"init\n")
        self.assertIn(b"init [2]", self.run_line(b"ps aux | grep ' 1 '"))

    def test_follows_a_configured_process_list(self) -> None:
        self.proto.user.server.process = [
            {"PID": 1, "COMMAND": "/lib/systemd/systemd --system --deserialize 19"}
        ]
        self.assertEqual(self.run_line(b"cat /proc/1/comm"), b"systemd\n")

    def test_name_is_cut_to_fifteen_bytes(self) -> None:
        self.proto.user.server.process = [
            {"PID": 1, "COMMAND": "/sbin/a-very-long-init-program-name"}
        ]
        self.assertEqual(self.run_line(b"cat /proc/1/comm"), b"a-very-long-ini\n")
