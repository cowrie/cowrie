# SPDX-FileCopyrightText: 2026 Aryamann Srivastava
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: uname must print the fields it is asked for in GNU order, with -p and -i
# ABOUTME: unknown as on Debian, and leave those two out of -a.

from __future__ import annotations

import os
import unittest

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class UnameTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        self.assertTrue(output.endswith(PROMPT), output)
        return output[: -len(PROMPT)]

    def test_processor_and_platform_are_unknown(self) -> None:
        self.assertEqual(self.run_line(b"uname -p"), b"unknown\n")
        self.assertEqual(self.run_line(b"uname -i"), b"unknown\n")
        self.assertEqual(self.run_line(b"uname --processor"), b"unknown\n")

    def test_fields_in_gnu_order(self) -> None:
        machine = self.run_line(b"uname -m").strip()
        self.assertEqual(
            self.run_line(b"uname -i -p -m"), machine + b" unknown unknown\n"
        )

    def test_all_leaves_out_unknown_fields(self) -> None:
        self.assertNotIn(b"unknown", self.run_line(b"uname -a"))
        self.assertEqual(self.run_line(b"uname -a"), self.run_line(b"uname -snrvmo"))


if __name__ == "__main__":
    unittest.main()
