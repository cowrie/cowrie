# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the bash builtin enable, compared with bash 5.2 of
# ABOUTME: Debian 12.

from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellEnableTests(unittest.TestCase):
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
        return output

    def test_alone_it_lists_the_builtins(self) -> None:
        lines = self.run_line(b"enable").split(b"\n")
        self.assertEqual(lines[:3], [b"enable .", b"enable :", b"enable ["])
        self.assertEqual(lines[60], b"enable wait")
        self.assertEqual(lines[61], PROMPT)

    def test_a_builtin_is_accepted(self) -> None:
        self.assertEqual(self.run_line(b"enable echo cd; echo $?"), b"0\n" + PROMPT)

    def test_another_name_is_refused(self) -> None:
        self.assertEqual(
            self.run_line(b"enable foo; echo $?"),
            b"-bash: enable: foo: not a shell builtin\n1\n" + PROMPT,
        )

    def test_no_builtin_is_switched_off(self) -> None:
        self.assertEqual(self.run_line(b"enable -n; echo $?"), b"0\n" + PROMPT)

    def test_an_option_it_does_not_have(self) -> None:
        self.assertEqual(
            self.run_line(b"enable -x; echo $?"),
            b"-bash: enable: -x: invalid option\n"
            b"enable: usage: enable [-a] [-dnps] [-f filename] [name ...]\n2\n"
            + PROMPT,
        )
