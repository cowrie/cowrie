# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the which command: one match per name unless -a is
# ABOUTME: given, and the exit statuses of the debianutils original.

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


class ShellWhichCommandTests(unittest.TestCase):
    """Tests for cowrie/commands/which.py, expected values from Debian 12."""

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

    def run_line(self, line: bytes) -> bytes:
        self.proto.lineReceived(line + b"\n")
        value: bytes = self.tr.value()
        self.assertTrue(value.endswith(PROMPT))
        return value[: -len(PROMPT)]

    def test_first_match_only(self) -> None:
        """/bin is a link to /usr/bin, so ls is found twice on PATH; which
        names the first match alone."""
        self.assertEqual(self.run_line(b"which ls; echo $?"), b"/usr/bin/ls\n0\n")

    def test_result_can_be_run(self) -> None:
        """A script that runs what which names gets one path, not two lines."""
        self.assertEqual(self.run_line(b"$(which echo) found"), b"found\n")

    def test_all_matches(self) -> None:
        self.assertEqual(
            self.run_line(b"which -a ls; echo $?"), b"/usr/bin/ls\n/bin/ls\n0\n"
        )

    def test_missing_name_fails(self) -> None:
        self.assertEqual(
            self.run_line(b"which ls nosuchcommand cat; echo $?"),
            b"/usr/bin/ls\n/usr/bin/cat\n1\n",
        )

    def test_no_name_fails(self) -> None:
        self.assertEqual(self.run_line(b"which; echo $?"), b"1\n")

    def test_unknown_option(self) -> None:
        self.assertEqual(
            self.run_line(b"which -x ls; echo $?"),
            b"Illegal option -x\nUsage: /usr/bin/which [-a] args\n2\n",
        )

    def test_name_with_a_slash_is_a_path(self) -> None:
        self.assertEqual(
            self.run_line(b"which /bin/ls ./nosuchcommand; echo $?"), b"/bin/ls\n1\n"
        )

    def test_non_executable_path_is_not_a_command(self) -> None:
        """/etc/passwd exists but has no execute bit, so which does
        not name it and fails, as the real which does."""
        self.assertEqual(self.run_line(b"which /etc/passwd; echo $?"), b"1\n")

    def test_non_executable_file_on_path_is_skipped(self) -> None:
        line = (
            b"export PATH=/etc; which passwd; echo $?; "
            b"export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        )
        self.assertEqual(self.run_line(line), b"1\n")


if __name__ == "__main__":
    unittest.main()
