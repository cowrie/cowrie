# SPDX-FileCopyrightText: 2026 Anbuchelvan Ganesan
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import errno
import os
import tempfile
import unittest

from cowrie.shell import fs
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class CreateUnderFileTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.passwd = self.proto.fs.getfile("/etc/passwd")[fs.A_CONTENTS]

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        return output

    def _assert_failed_and_unchanged(self) -> None:
        self.assertEqual(self._run(b"echo $?"), b"1\n" + PROMPT)
        node = self.proto.fs.getfile("/etc/passwd")
        self.assertEqual(node[fs.A_TYPE], fs.T_FILE)
        self.assertEqual(node[fs.A_CONTENTS], self.passwd)
        self.assertFalse(self.proto.fs.exists("/etc/passwd/x"))

    def test_redirect(self) -> None:
        for line in (b"echo a > /etc/passwd/x", b"echo a >> /etc/passwd/x"):
            with self.subTest(line=line):
                self.assertEqual(
                    self._run(line),
                    b"-bash: /etc/passwd/x: Not a directory\n" + PROMPT,
                )
                self._assert_failed_and_unchanged()

    def test_touch(self) -> None:
        self.assertEqual(
            self._run(b"touch /etc/passwd/x /tmp/t"),
            b"touch: cannot touch '/etc/passwd/x': Not a directory\n" + PROMPT,
        )
        self._assert_failed_and_unchanged()
        self.assertTrue(self.proto.fs.exists("/tmp/t"))

    def test_mkdir(self) -> None:
        self.assertEqual(
            self._run(b"mkdir /etc/passwd/x"),
            b"mkdir: cannot create directory '/etc/passwd/x': Not a directory\n"
            + PROMPT,
        )
        self._assert_failed_and_unchanged()

    def test_cp(self) -> None:
        self.assertEqual(
            self._run(b"cp /etc/hostname /etc/passwd/x"),
            b"cp: cannot stat '/etc/passwd/x': Not a directory\n" + PROMPT,
        )
        self._assert_failed_and_unchanged()

    def test_file_created_in_this_session(self) -> None:
        self._run(b"touch /tmp/f")
        for line, error in (
            (b"echo a > /tmp/f/x", b"-bash: /tmp/f/x: Not a directory\n"),
            (b"touch /tmp/f/x", b"touch: cannot touch '/tmp/f/x': Not a directory\n"),
            (
                b"mkdir /tmp/f/x",
                b"mkdir: cannot create directory '/tmp/f/x': Not a directory\n",
            ),
            (
                b"cp /etc/hostname /tmp/f/x",
                b"cp: cannot stat '/tmp/f/x': Not a directory\n",
            ),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), error + PROMPT)
                self.assertEqual(self._run(b"echo $?"), b"1\n" + PROMPT)
                self.assertFalse(self.proto.fs.exists("/tmp/f/x"))
        self.assertTrue(self.proto.fs.isfile("/tmp/f"))

    def test_relative_path(self) -> None:
        self._run(b"cd /etc")
        self.tr.clear()
        self.proto.lineReceived(b"touch passwd/x")
        self.assertEqual(
            self.tr.value(),
            b"touch: cannot touch 'passwd/x': Not a directory\n"
            + b"root@unitTest:/etc# ",
        )
        self.assertFalse(self.proto.fs.exists("/etc/passwd/x"))

    def test_filesystem_raises_enotdir(self) -> None:
        for create in (self.proto.fs.mkfile, self.proto.fs.mkdir):
            with self.subTest(create=create.__name__):
                with self.assertRaises(OSError) as cm:
                    create("/etc/passwd/x", 0, 0, 0, 0o100644)
                self.assertEqual(cm.exception.errno, errno.ENOTDIR)
        with self.assertRaises(fs.FileNotFound):
            self.proto.fs.mkfile("/nonexistent/x", 0, 0, 0, 0o100644)
        self.proto.fs.mkdir("/newdir", 0, 0, 4096, 0o40755)
        self.assertTrue(self.proto.fs.isdir("/newdir"))
