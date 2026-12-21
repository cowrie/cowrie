# SPDX-FileCopyrightText: 2024 Ritvik Dayal <ritvik@doxel.ai>
# SPDX-FileCopyrightText: 2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport
from cowrie.test.test_error_prefix import run_exec

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "
USR_ONE_PER_LINE = (
    b"bin\ngames\ninclude\nlib\nlib64\nlibexec\nlocal\nsbin\nshare\nsrc\n"
)


class ShellLsCommandTests(unittest.TestCase):
    """Test for cowrie/commands/ls.py."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def test_ls_command_001(self) -> None:
        self.proto.lineReceived(b"ls NonExisting; echo $?\n")
        self.assertEqual(
            self.tr.value(),
            b"ls: cannot access 'NonExisting': No such file or directory\n2\n" + PROMPT,
        )

    def test_ls_command_002(self) -> None:
        self.proto.lineReceived(b"ls /\n")
        self.assertEqual(
            self.tr.value(),
            b"bin   boot  dev   etc   home  lib   lib64 media mnt   opt   proc  root  run\n"
            b"sbin  srv   sys   tmp   usr   var\n" + PROMPT,
        )

    def test_ls_lines_end_without_padding(self) -> None:
        """GNU ls pads between columns only, never after the last name."""
        for line, expected in (
            (b"ls -d /tmp\n", b"/tmp\n"),
            (b"ls .bashrc\n", b".bashrc\n"),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def assertInColumns(self, output: bytes, names: bytes) -> None:
        """``output`` lists every one of ``names`` (one per line), several to a
        line. Which name goes in which column is not checked: GNU ls -C fills
        the columns top to bottom and -x the rows left to right."""
        rows = output.splitlines()
        self.assertLess(len(rows), len(names.splitlines()))
        self.assertEqual(
            sorted(name for row in rows for name in row.split()),
            sorted(names.splitlines()),
        )

    def test_ls_into_a_pipe_writes_one_name_per_line(self) -> None:
        """GNU ls writes columns only to a terminal."""
        for line, expected in (
            (b"ls / | wc -l\n", b"19\n"),
            (b"ls / | head -n 2\n", b"bin\nboot\n"),
            (b"ls / | grep bin\n", b"bin\nsbin\n"),
            (b"echo $(ls / | grep bin)\n", b"bin sbin\n"),
            (b"for d in $(ls /); do echo $d; done | tail -n 1\n", b"var\n"),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_ls_into_a_file_writes_one_name_per_line(self) -> None:
        self.proto.lineReceived(b"ls / > /tmp/names; head -n 3 /tmp/names\n")
        self.assertEqual(self.tr.value(), b"bin\nboot\ndev\n" + PROMPT)

    def test_ls_without_a_pty_writes_one_name_per_line(self) -> None:
        """sshd runs `ssh host ls` on a pipe, not a terminal."""
        self.assertEqual(run_exec(b"ls /usr"), USR_ONE_PER_LINE)
        self.assertInColumns(run_exec(b"ls -C /usr"), USR_ONE_PER_LINE)

    def test_ls_one_per_line_option(self) -> None:
        """-1 gives one name per line on a terminal too; -C columns in a pipe."""
        self.proto.lineReceived(b"ls -1 /usr\n")
        self.assertEqual(self.tr.value(), USR_ONE_PER_LINE + PROMPT)
        self.tr.clear()
        self.proto.lineReceived(b"ls -C /usr | cat\n")
        self.assertInColumns(
            bytes(self.tr.value()).removesuffix(PROMPT), USR_ONE_PER_LINE
        )

    def test_ls_command_003(self) -> None:
        self.proto.lineReceived(b"ls -l /\n")
        output = self.tr.value()
        self.assertIn(b"drwxr-xr-x 1 root root 4096 ", output)
        self.assertIn(b"lrwxrwxrwx 1 root root    7 ", output)
        self.assertIn(b" bin -> usr/bin\n", output)
        self.assertTrue(output.endswith(PROMPT))

    def test_ls_command_004(self) -> None:
        self.proto.lineReceived(b"ls -lh /\n")
        output = self.tr.value()
        # -h prints human-readable sizes (4096 -> 4.0K)
        self.assertIn(b"drwxr-xr-x 1 root root 4.0K ", output)
        self.assertNotIn(b" 4096 ", output)
        self.assertTrue(output.endswith(PROMPT))

    def test_ls_long_names_a_file_as_typed(self) -> None:
        for arg, shown in (
            (b".bashrc", b" .bashrc\n"),
            (b"../root/.bashrc", b" ../root/.bashrc\n"),
            (b"/root/.bashrc", b" /root/.bashrc\n"),
            # the shell would expand ~ before ls sees it
            (b"~/.bashrc", b" /root/.bashrc\n"),
        ):
            with self.subTest(arg=arg):
                self.tr.clear()
                self.proto.lineReceived(b"ls -l " + arg + b"\n")
                self.assertTrue(self.tr.value().endswith(shown + PROMPT))

    def test_ls_names_a_quoted_tilde_as_typed(self) -> None:
        """A quoted ~ reaches ls unexpanded, and ls reports it that way."""
        self.proto.lineReceived(b"ls '~nosuch' \"~/nosuch\"\n")
        self.assertEqual(
            self.tr.value(),
            b"ls: cannot access '~nosuch': No such file or directory\n"
            b"ls: cannot access '~/nosuch': No such file or directory\n" + PROMPT,
        )

    def test_ls_names_a_file_as_typed(self) -> None:
        self.proto.lineReceived(b"ls .bashrc\n")
        self.assertTrue(self.tr.value().startswith(b".bashrc"))

    def test_ls_directory_flag_names_the_directory_as_typed(self) -> None:
        self.proto.lineReceived(b"ls -ld .\n")
        self.assertTrue(self.tr.value().endswith(b" .\n" + PROMPT))
