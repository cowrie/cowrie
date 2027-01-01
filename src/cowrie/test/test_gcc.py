# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the gcc command: compiling takes a moment, then leaves an
# ABOUTME: output file and returns the prompt; Ctrl-C stops it.

from __future__ import annotations

import os
import tempfile
import unittest
from unittest.mock import patch

from twisted.internet.task import Clock

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class GccTests(unittest.TestCase):
    def setUp(self) -> None:
        self.clock = Clock()
        patcher = patch("cowrie.shell.command.reactor", self.clock)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.addCleanup(self.proto.connectionLost)
        self.proto.lineReceived(b"echo 'int main(){}' > /tmp/x.c")
        self.tr.clear()

    def test_compile_leaves_output_file_then_prompt(self) -> None:
        self.proto.lineReceived(b"gcc /tmp/x.c")
        self.assertEqual(self.tr.value(), b"", "prompt came back before compiling")

        self.clock.advance(2)

        self.assertTrue(self.proto.fs.exists("/root/a.out"))
        self.assertEqual(self.tr.value(), PROMPT)

    def test_ctrl_c_stops_compile(self) -> None:
        self.proto.lineReceived(b"gcc /tmp/x.c")

        self.proto.handle_CTRL_C()
        self.clock.advance(2)

        self.assertFalse(self.proto.fs.exists("/root/a.out"))
        self.assertEqual(self.tr.value(), b"^C\n" + PROMPT)

    def test_no_input_files_returns_prompt(self) -> None:
        self.proto.lineReceived(b"gcc")

        self.assertEqual(
            self.tr.value(),
            b"gcc: fatal error: no input files\ncompilation terminated.\n" + PROMPT,
        )

    def test_unwritable_output_file_fails_like_ld(self) -> None:
        self.proto.lineReceived(b"echo f > /tmp/f")
        for target, reason in (
            (b"/nonexistent/x", b"No such file or directory"),
            (b"/tmp/f/x", b"Not a directory"),
            (b"/proc/x", b"Permission denied"),
        ):
            with self.subTest(target=target):
                self.tr.clear()
                self.proto.lineReceived(b"gcc /tmp/x.c -o " + target)
                self.clock.advance(2)
                self.assertEqual(
                    self.tr.value(),
                    b"/usr/bin/ld: cannot open output file "
                    + target
                    + b": "
                    + reason
                    + b"\ncollect2: error: ld returned 1 exit status\n"
                    + PROMPT,
                )
                self.tr.clear()
                self.proto.lineReceived(b"echo $?")
                self.assertEqual(self.tr.value(), b"1\n" + PROMPT)
        self.assertTrue(self.proto.fs.isfile("/tmp/f"))
        self.assertFalse(self.proto.fs.exists("/nonexistent/x"))

    def test_output_to_directory_keeps_directory(self) -> None:
        self.proto.lineReceived(b"gcc /tmp/x.c -o /tmp")
        self.clock.advance(2)
        self.assertEqual(
            self.tr.value(),
            b"/usr/bin/ld: cannot open output file /tmp: Is a directory\n"
            b"collect2: error: ld returned 1 exit status\n" + PROMPT,
        )
        self.tr.clear()
        self.proto.lineReceived(b"echo $?")
        self.assertEqual(self.tr.value(), b"1\n" + PROMPT)
        self.assertTrue(self.proto.fs.isdir("/tmp"))
        self.assertTrue(self.proto.fs.exists("/tmp/x.c"))

    def test_relative_output_file(self) -> None:
        self.proto.lineReceived(b"cd /tmp")
        self.tr.clear()
        self.proto.lineReceived(b"gcc x.c -o prog")
        self.clock.advance(2)
        self.proto.lineReceived(b"echo $?")
        self.assertEqual(
            self.tr.value(), b"root@unitTest:/tmp# 0\nroot@unitTest:/tmp# "
        )
        self.assertTrue(self.proto.fs.isfile("/tmp/prog"))
