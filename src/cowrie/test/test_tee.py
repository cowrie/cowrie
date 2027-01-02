# SPDX-FileCopyrightText: 2020 Matej Dujava <mdujava@gmail.com>
# SPDX-FileCopyrightText: 2020-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.shell.fs import A_SIZE
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellTeeCommandTests(unittest.TestCase):
    """Tests for cowrie/commands/tee.py."""

    proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
    tr = FakeTransport("", "31337")

    @classmethod
    def setUpClass(cls) -> None:
        cls.proto.makeConnection(cls.tr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proto.connectionLost()

    def setUp(self) -> None:
        self.tr.clear()

    def test_tee_command_001(self) -> None:
        self.proto.lineReceived(b"tee /a/b/c/d\n")
        self.assertEqual(self.tr.value(), b"tee: /a/b/c/d: No such file or directory\n")
        # tee still waiting input from stdin
        self.proto.handle_CTRL_C()

    def test_tee_command_002(self) -> None:
        self.proto.lineReceived(b"tee /a/b/c/d\n")
        self.proto.handle_CTRL_C()
        self.assertEqual(
            self.tr.value(), b"tee: /a/b/c/d: No such file or directory\n^C\n" + PROMPT
        )

    def test_tee_command_003(self) -> None:
        self.proto.lineReceived(b"tee a\n")
        self.proto.lineReceived(b"test\n")
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_tee_command_004(self) -> None:
        self.proto.lineReceived(b"echo test | tee\n")
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_tee_command_005(self) -> None:
        self.proto.lineReceived(b"tee\n")
        self.proto.lineReceived(b"test\n")
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_tee_preserves_binary_and_unterminated_input(self) -> None:
        self.proto.lineReceived(b"printf '\\x00\\xff\\xfe' | tee /tmp/bin")
        self.assertEqual(self.tr.value(), b"\x00\xff\xfe" + PROMPT)
        self.tr.clear()
        self.proto.lineReceived(b"printf abc | tee")
        self.assertEqual(self.tr.value(), b"abc" + PROMPT)

    def test_tee_empty_stdin_exits(self) -> None:
        self.proto.lineReceived(b"printf '' | tee /tmp/empty")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_tee_ignore_interrupts_short_option(self) -> None:
        self.proto.lineReceived(b"tee -i\n")
        self.proto.handle_CTRL_C()
        # Ctrl-C is ignored: no ^C, no prompt, tee is still reading stdin.
        self.assertEqual(self.tr.value(), b"")
        self.proto.lineReceived(b"test\n")
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_tee_ignore_interrupts_long_option(self) -> None:
        self.proto.lineReceived(b"tee --ignore-interrupts\n")
        self.proto.handle_CTRL_C()
        self.assertEqual(self.tr.value(), b"")
        self.proto.lineReceived(b"test\n")
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_tee_stores_contents(self) -> None:
        self.proto.lineReceived(b"echo one | tee /tmp/t1 /tmp/t2 > /dev/null\n")
        self.proto.lineReceived(b"cat /tmp/t1 /tmp/t2\n")
        self.assertEqual(self.tr.value(), PROMPT + b"one\none\n" + PROMPT)

    def test_tee_stores_binary_contents(self) -> None:
        self.proto.lineReceived(b"printf '\\x00\\xff' | tee /tmp/t3 > /dev/null\n")
        self.proto.lineReceived(b"cat /tmp/t3\n")
        self.assertEqual(self.tr.value(), PROMPT + b"\x00\xff" + PROMPT)

    def test_tee_truncates(self) -> None:
        self.proto.lineReceived(b"echo one > /tmp/t4\n")
        self.proto.lineReceived(b"echo two | tee /tmp/t4 > /dev/null\n")
        self.proto.lineReceived(b"cat /tmp/t4\n")
        self.assertEqual(self.tr.value(), PROMPT * 2 + b"two\n" + PROMPT)

    def test_tee_append_keeps_contents(self) -> None:
        self.proto.lineReceived(b"echo one > /tmp/t5\n")
        self.proto.lineReceived(b"echo two | tee -a /tmp/t5 > /dev/null\n")
        self.proto.lineReceived(b"cat /tmp/t5\n")
        self.assertEqual(self.tr.value(), PROMPT * 2 + b"one\ntwo\n" + PROMPT)

    def test_tee_stores_typed_lines(self) -> None:
        self.proto.lineReceived(b"tee /tmp/t6\n")
        self.proto.lineReceived(b"one\n")
        self.proto.lineReceived(b"two\n")
        self.proto.handle_CTRL_D()
        self.tr.clear()
        self.proto.lineReceived(b"cat /tmp/t6\n")
        self.assertEqual(self.tr.value(), b"one\ntwo\n" + PROMPT)

    def test_tee_proc_is_denied(self) -> None:
        self.proto.lineReceived(b"echo one | tee /proc/x\n")
        self.assertEqual(
            self.tr.value(), b"tee: /proc/x: Permission denied\none\n" + PROMPT
        )

    def test_tee_dev_null(self) -> None:
        self.proto.lineReceived(b"echo one | tee /dev/null\n")
        self.assertEqual(self.tr.value(), b"one\n" + PROMPT)

    def test_tee_same_file_twice(self) -> None:
        self.proto.lineReceived(b"echo one | tee /tmp/t7 /tmp/../tmp/t7 > /dev/null\n")
        self.proto.lineReceived(b"cat /tmp/t7\n")
        self.assertEqual(self.tr.value(), PROMPT + b"one\n" + PROMPT)

    def test_tee_append_same_file_twice(self) -> None:
        self.proto.lineReceived(b"echo one > /tmp/t8\n")
        self.proto.lineReceived(b"echo two | tee -a /tmp/t8 /tmp/t8 > /dev/null\n")
        self.proto.lineReceived(b"cat /tmp/t8\n")
        self.assertEqual(self.tr.value(), PROMPT * 2 + b"one\ntwo\ntwo\n" + PROMPT)
        node = self.proto.fs.getfile("/tmp/t8")
        assert node is not None
        self.assertEqual(node[A_SIZE], len(b"one\ntwo\ntwo\n"))
