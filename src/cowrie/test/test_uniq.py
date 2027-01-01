# SPDX-FileCopyrightText: 2020 Matej Dujava <mdujava@gmail.com>
# SPDX-FileCopyrightText: 2020 Peter Sufliarsky
# SPDX-FileCopyrightText: 2020-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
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


class ShellUniqCommandTests(unittest.TestCase):
    """Tests for cowrie/commands/uniq.py."""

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

    def test_uniq_command_001(self) -> None:
        self.proto.lineReceived(b"echo test | uniq\n")
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_uniq_command_002(self) -> None:
        self.proto.lineReceived(b'echo -e "test\ntest\ntest" | uniq\n')
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_uniq_command_003(self) -> None:
        self.proto.lineReceived(b"uniq\n")
        self.proto.lineReceived(b"test\n")
        self.proto.lineReceived(b"test\n")
        self.proto.lineReceived(b"test\n")
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"test\n\n" + PROMPT)


class ShellUniqArgumentTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self._run(b"printf 'b\\na\\na\\nA\\nc\\n' > /tmp/t")

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        return output

    def test_reads_the_input_file(self) -> None:
        self.assertEqual(self._run(b"uniq /tmp/t"), b"b\na\nA\nc\n" + PROMPT)

    def test_input_file_wins_over_piped_stdin(self) -> None:
        self.assertEqual(self._run(b"echo x | uniq /tmp/t"), b"b\na\nA\nc\n" + PROMPT)

    def test_dash_reads_stdin(self) -> None:
        self.assertEqual(self._run(b"uniq - < /tmp/t"), b"b\na\nA\nc\n" + PROMPT)

    def test_options(self) -> None:
        for line, expected in (
            (b"uniq -c /tmp/t", b"      1 b\n      2 a\n      1 A\n      1 c\n"),
            (b"uniq -d /tmp/t", b"a\n"),
            (b"uniq -u /tmp/t", b"b\nA\nc\n"),
            (b"uniq -i /tmp/t", b"b\na\nc\n"),
            (b"uniq -ic /tmp/t", b"      1 b\n      3 a\n      1 c\n"),
            (b"uniq --count --repeated /tmp/t", b"      2 a\n"),
            (b"uniq -du /tmp/t", b""),
            (b"cat /tmp/t | uniq -c", b"      1 b\n      2 a\n      1 A\n      1 c\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected + PROMPT)

    def test_options_on_typed_input(self) -> None:
        self.tr.clear()
        for line in (b"uniq -c", b"x", b"x", b"y"):
            self.proto.lineReceived(line)
        self.proto.handle_CTRL_D()
        self.assertTrue(
            self.tr.value().endswith(b"      2 x\n      1 y\n" + PROMPT),
            self.tr.value(),
        )

    def test_output_operand_writes_to_file_not_stdout(self) -> None:
        self.assertEqual(self._run(b"uniq /tmp/t /tmp/out"), PROMPT)
        self.assertEqual(self._run(b"echo $?"), b"0\n" + PROMPT)
        # b\na\nA\nc\n
        self.assertIn(b" 8 ", self._run(b"ls -l /tmp/out"))

    def test_output_operand_with_count(self) -> None:
        self.assertEqual(self._run(b"uniq -c /tmp/t /tmp/out"), PROMPT)
        # "      1 b\n      2 a\n      1 A\n      1 c\n"
        self.assertIn(b" 40 ", self._run(b"ls -l /tmp/out"))

    def test_output_operand_with_dash_stdin(self) -> None:
        self.assertEqual(self._run(b"uniq - /tmp/out < /tmp/t"), PROMPT)
        self.assertIn(b" 8 ", self._run(b"ls -l /tmp/out"))

    def test_output_operand_errors(self) -> None:
        for line, expected in (
            (b"uniq /tmp/t /tmp", b"uniq: /tmp: Is a directory\n"),
            (
                b"uniq /tmp/t /nope/out",
                b"uniq: /nope/out: No such file or directory\n",
            ),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected + PROMPT)
                self.assertEqual(self._run(b"echo $?"), b"1\n" + PROMPT)

    def test_version(self) -> None:
        self.assertTrue(
            self._run(b"uniq --version").startswith(b"uniq (GNU coreutils) 9.1\n")
        )
        self.assertEqual(self._run(b"echo $?"), b"0\n" + PROMPT)

    def test_errors(self) -> None:
        for line, expected in (
            (b"uniq /nonexistent", b"uniq: /nonexistent: No such file or directory\n"),
            (b"uniq /tmp", b"uniq: error reading '/tmp': Is a directory\n"),
            (
                b"uniq -x /tmp/t",
                b"uniq: invalid option -- 'x'\n"
                b"Try 'uniq --help' for more information.\n",
            ),
            (
                b"uniq --foo /tmp/t",
                b"uniq: unrecognized option '--foo'\n"
                b"Try 'uniq --help' for more information.\n",
            ),
            (
                b"uniq --count=3 /tmp/t",
                b"uniq: option '--count' doesn't allow an argument\n"
                b"Try 'uniq --help' for more information.\n",
            ),
            (
                b"uniq /tmp/t a b",
                b"uniq: extra operand 'b'\nTry 'uniq --help' for more information.\n",
            ),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), expected + PROMPT)
                self.assertEqual(self._run(b"echo $?"), b"1\n" + PROMPT)
