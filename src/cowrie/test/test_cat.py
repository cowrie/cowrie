# SPDX-FileCopyrightText: 2020 Matej Dujava <mdujava@gmail.com>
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


class ShellCatCommandTests(unittest.TestCase):
    """Test for cowrie/commands/cat.py."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def test_cat_command_001(self) -> None:
        self.proto.lineReceived(b"cat nonExisting\n")
        self.assertEqual(
            self.tr.value(), b"cat: nonExisting: No such file or directory\n" + PROMPT
        )

    def test_cat_exit_status(self) -> None:
        # GNU cat exits 1 when any file could not be read, after reading the
        # rest, and on an invalid option; otherwise 0.
        for line, expected in (
            (b"cat /etc/hostname > /dev/null; echo $?", b"0\n"),
            (
                b"cat nonExisting; echo $?",
                b"cat: nonExisting: No such file or directory\n1\n",
            ),
            (b"cat /; echo $?", b"cat: /: Is a directory\n1\n"),
            (
                b"cat nonExisting /etc/hostname > /dev/null; echo $?",
                b"cat: nonExisting: No such file or directory\n1\n",
            ),
            (
                b"cat -Z; echo $?",
                b"cat: invalid option -- 'Z'\n"
                b"Try 'cat --help' for more information.\n1\n",
            ),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_cat_command_002(self) -> None:
        self.proto.lineReceived(b"echo test | cat -\n")
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_cat_command_003(self) -> None:
        self.proto.lineReceived(b"echo 1 | cat\n")
        self.proto.lineReceived(b"echo 2\n")
        self.proto.handle_CTRL_D()
        self.assertEqual(
            self.tr.value(), b"1\n" + PROMPT + b"2\n" + PROMPT + b"logout\n"
        )

    def test_cat_numbers_lines_with_a_tab(self) -> None:
        # GNU cat -n: the number in six columns, a tab, the line.
        self.proto.lineReceived(b"echo Hi | cat -n")
        self.assertEqual(self.tr.value(), b"     1\tHi\n" + PROMPT)

    def test_cat_adds_no_newline(self) -> None:
        # cat copies its input: a last line without a newline stays that way.
        for line, expected in (
            (b"printf abc | cat", b"abc"),
            (b"printf 'a\\nb' | cat", b"a\nb"),
            (b"printf 'a\\nb' | cat -n", b"     1\ta\n     2\tb"),
            (b"printf abc | cat | wc -c", b"3\n"),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_cat_options_change_the_output(self) -> None:
        # The options cat accepts and lists in --help, checked against GNU
        # cat 9.1.
        for line, expected in (
            (
                b"printf 'a\\n\\nb\\n' | cat -b",
                b"     1\ta\n\n     2\tb\n",
            ),
            (
                b"printf 'a\\n\\nb\\n' | cat -bn",
                b"     1\ta\n\n     2\tb\n",
            ),
            (b"printf 'a\\n\\n\\n\\nb\\n' | cat -s", b"a\n\nb\n"),
            (b"printf '\\n\\n\\na\\n' | cat -s", b"\na\n"),
            (
                b"printf 'a\\n\\n\\nb\\n' | cat -sn",
                b"     1\ta\n     2\t\n     3\tb\n",
            ),
            (b"printf 'a\\n\\nb' | cat -E", b"a$\n$\nb"),
            (b"printf 'a\\r\\n\\r\\n' | cat -E", b"a^M$\n^M$\n"),
            (b"printf 'a\\r\\r\\nb\\r' | cat -E", b"a\r^M$\nb\r"),
            (b"printf 'a\\tb\\n' | cat -T", b"a^Ib\n"),
            (b"printf 'a\\tb\\001\\n' | cat -v", b"a\tb^A\n"),
            (b"printf '\\177\\211\\351\\377\\n' | cat -v", b"^?M-^IM-iM-^?\n"),
            (b"printf 'a\\tb\\001\\n' | cat -A", b"a^Ib^A$\n"),
            (b"printf 'a\\tb\\001\\n' | cat -e", b"a\tb^A$\n"),
            (b"printf 'a\\tb\\001\\n' | cat -t", b"a^Ib^A\n"),
            (b"printf 'a\\tb\\n' | cat -u", b"a\tb\n"),
            (
                b"printf 'a\\n\\n\\nb\\tc\\n' | cat --number-nonblank"
                b" --squeeze-blank --show-ends --show-tabs",
                b"     1\ta$\n$\n     2\tb^Ic$\n",
            ),
            (b"printf '\\001\\n' | cat --show-all", b"^A$\n"),
            (b"printf '\\001\\n' | cat --show-nonprinting", b"^A\n"),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_cat_options_carry_over_files(self) -> None:
        # Line numbers, runs of empty lines and a line without a newline
        # go on from one file to the next.
        self.proto.lineReceived(b"printf 'a' > f1; printf 'b\\n\\n' > f2")
        self.proto.lineReceived(b"printf '\\nc\\n' > f3")
        self.tr.clear()
        self.proto.lineReceived(b"cat -ns f1 f2 f3")
        self.assertEqual(self.tr.value(), b"     1\tab\n     2\t\n     3\tc\n" + PROMPT)

    def test_cat_version(self) -> None:
        self.proto.lineReceived(b"cat --version")
        self.assertTrue(
            self.tr.value().startswith(b"cat (GNU coreutils) 9.1\n"),
            self.tr.value(),
        )
        self.assertTrue(self.tr.value().endswith(b"Stallman.\n" + PROMPT))

    def test_cat_command_004(self) -> None:
        self.proto.lineReceived(b"cat\n")
        self.proto.lineReceived(b"test\n")
        self.proto.handle_CTRL_C()
        self.assertEqual(self.tr.value(), b"test\n^C\n" + PROMPT)
