# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: /etc/machine-id must exist, hold 32 hex digits and stay the same for
# ABOUTME: every session and every restart, as on one installed system.

from __future__ import annotations

import os
import unittest
from unittest.mock import patch

from cowrie.core.config import CowrieConfig
from cowrie.shell import protocol
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport
from cowrie.test.shell_session import PROMPT


def run_line(line: bytes) -> bytes:
    """The output of one line in a session of its own."""
    proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
    transport = FakeTransport("", "31337")
    proto.makeConnection(transport)
    transport.clear()
    proto.lineReceived(line + b"\n")
    output: bytes = transport.value()
    proto.connectionLost()
    assert output.endswith(PROMPT), output
    return output[: -len(PROMPT)]


class MachineIdTests(unittest.TestCase):
    def setUp(self) -> None:
        protocol.machine_id.cache_clear()
        self.addCleanup(protocol.machine_id.cache_clear)

    def configure(self, value: str) -> None:
        CowrieConfig.set("honeypot", "machine_id", value)
        self.addCleanup(CowrieConfig.remove_option, "honeypot", "machine_id")

    def test_is_32_hex_digits_and_a_newline(self) -> None:
        self.assertRegex(run_line(b"cat /etc/machine-id"), rb"^[0-9a-f]{32}\n$")

    def test_every_session_reads_the_same_value(self) -> None:
        first = run_line(b"cat /etc/machine-id")
        second = run_line(b"cat /etc/machine-id")
        self.assertEqual(second, first)

    def name_host(self, hostname: str, sensor: str = "sensor") -> bytes:
        """The default value of a newly started honeypot with this hostname
        and sensor UUID."""
        settings = {
            "COWRIE_HONEYPOT_HOSTNAME": hostname,
            "COWRIE_HONEYPOT_UUID": sensor,
        }
        with patch.dict(os.environ, settings):
            protocol.machine_id.cache_clear()
            return protocol.machine_id()

    def test_default_is_a_version_4_uuid(self) -> None:
        for number in range(50):
            self.assertRegex(
                self.name_host(f"host{number}"),
                rb"^[0-9a-f]{12}4[0-9a-f]{3}[89ab][0-9a-f]{15}\n$",
            )

    def test_default_stays_the_same_after_a_restart(self) -> None:
        first = self.name_host("web01")
        second = self.name_host("web01")
        self.assertEqual(second, first)

    def test_default_differs_between_hostnames(self) -> None:
        self.assertNotEqual(self.name_host("web01"), self.name_host("web02"))

    def test_default_differs_between_sensors_with_one_hostname(self) -> None:
        self.assertNotEqual(
            self.name_host("svr04", "one"), self.name_host("svr04", "two")
        )

    def test_configured_value(self) -> None:
        self.configure("0123456789ABCDEF0123456789abcdef")
        self.assertEqual(
            run_line(b"cat /etc/machine-id"), b"0123456789abcdef0123456789abcdef\n"
        )

    def test_malformed_configured_value_is_not_used(self) -> None:
        self.configure("not-a-machine-id")
        self.assertRegex(protocol.machine_id(), rb"^[0-9a-f]{32}\n$")

    def test_listed_with_its_size(self) -> None:
        self.assertRegex(
            run_line(b"ls -l /etc/machine-id"),
            rb"^-r--r--r-- 1 root root 33 .* /etc/machine-id\n$",
        )

    def test_command_substitution_reads_it(self) -> None:
        self.assertRegex(
            run_line(b"echo M:`cat /etc/machine-id`"), rb"^M:[0-9a-f]{32}\n$"
        )
