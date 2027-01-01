# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
# SPDX-FileCopyrightText: 2026 Dhyey Patel
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the ulimit builtin: it reports the session limits
# ABOUTME: as bash does, and a limit set in the session stays set.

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


class ShellUlimitCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line + b"\n")
        output: bytes = self.tr.value()
        self.assertTrue(output.endswith(PROMPT), output)
        return output[: -len(PROMPT)]

    def test_plain_ulimit_is_file_size(self) -> None:
        self.assertEqual(self.run_line(b"ulimit"), b"unlimited\n")

    def test_open_files(self) -> None:
        self.assertEqual(self.run_line(b"ulimit -n"), b"1024\n")
        self.assertEqual(self.run_line(b"ulimit -Hn"), b"524288\n")

    def test_core_file_size(self) -> None:
        self.assertEqual(self.run_line(b"ulimit -c"), b"0\n")

    def test_all_lists_every_resource(self) -> None:
        output = self.run_line(b"ulimit -a")
        self.assertIn(b"open files                          (-n) 1024\n", output)
        self.assertIn(b"stack size                  (kbytes, -s) 8192\n", output)
        self.assertEqual(len(output.splitlines()), 17)

    def test_set_limit_stays_for_the_session(self) -> None:
        self.assertEqual(self.run_line(b"ulimit -n 4096; ulimit -n"), b"4096\n")

    def test_invalid_option(self) -> None:
        output = self.run_line(b"ulimit -Z; echo $?")
        self.assertIn(b"ulimit: -Z: invalid option\n", output)
        self.assertTrue(output.endswith(b"2\n"), output)

    def test_invalid_number(self) -> None:
        output = self.run_line(b"ulimit -n abc; echo $?")
        self.assertIn(b"ulimit: abc: invalid number\n", output)
        self.assertTrue(output.endswith(b"1\n"), output)

    def test_unicode_and_oversized_numbers_do_not_crash(self) -> None:
        out_uni = self.run_line("ulimit -n ²; echo $?".encode())
        self.assertIn("ulimit: ²: invalid number\n".encode(), out_uni)
        self.assertTrue(out_uni.endswith(b"1\n"), out_uni)

        huge = "9" * 5000
        out_huge = self.run_line(f"ulimit -n {huge}; echo $?".encode())
        self.assertIn(b"limit out of range\n", out_huge)
        self.assertTrue(out_huge.endswith(b"1\n"), out_huge)

    def test_setting_core_size_and_pipe_size_readonly(self) -> None:
        self.assertEqual(self.run_line(b"ulimit -c 0; echo $?"), b"0\n")
        self.assertEqual(
            self.run_line(b"ulimit -c unlimited; ulimit -c"), b"unlimited\n"
        )
        out = self.run_line(b"ulimit -p 16; echo $?")
        self.assertIn(b"pipe size: cannot modify limit: Invalid argument\n", out)
        self.assertTrue(out.endswith(b"1\n"), out)

    def test_soft_cannot_exceed_hard_and_sh_reads_soft(self) -> None:
        self.assertEqual(self.run_line(b"ulimit -SHn"), b"1024\n")
        self.assertEqual(self.run_line(b"ulimit -HSn"), b"1024\n")
        out_low = self.run_line(b"ulimit -Hn 512; echo $?")
        self.assertIn(b"open files: cannot modify limit: Invalid argument\n", out_low)
        self.assertTrue(out_low.endswith(b"1\n"), out_low)
        out_high = self.run_line(b"ulimit -Sn 9999999; echo $?")
        self.assertIn(b"open files: cannot modify limit: Invalid argument\n", out_high)
        self.assertTrue(out_high.endswith(b"1\n"), out_high)
        # Existing limits remain unchanged after rejected updates.
        self.assertEqual(self.run_line(b"ulimit -Sn; ulimit -Hn"), b"1024\n524288\n")

    def test_all_ignores_extra_argument_and_long_option_error(self) -> None:
        output = self.run_line(b"ulimit -a 100; ulimit -f")
        self.assertIn(b"open files                          (-n) 1024\n", output)
        self.assertTrue(output.endswith(b"unlimited\n"), output)
        bad = self.run_line(b"ulimit --invalid; echo $?")
        self.assertIn(b"ulimit: --: invalid option\n", bad)
        self.assertTrue(bad.endswith(b"2\n"), bad)

    def test_child_shells_inherit_limits_without_leaking_back(self) -> None:
        self.run_line(b"ulimit -n 4096")
        self.assertEqual(self.run_line(b"echo $(ulimit -n)"), b"4096\n")
        self.assertEqual(self.run_line(b"(ulimit -n)"), b"4096\n")
        self.assertEqual(self.run_line(b"ulimit -n | cat"), b"4096\n")
        self.assertEqual(self.run_line(b"bash -c 'ulimit -n'"), b"4096\n")
        self.assertEqual(
            self.run_line(b"(ulimit -n 256; ulimit -n); ulimit -n"), b"256\n4096\n"
        )
