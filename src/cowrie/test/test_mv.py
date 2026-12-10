# SPDX-FileCopyrightText: 2026 Anbuchelvan Ganesan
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


class ShellMvIntoItselfTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        return output

    def test_directory_onto_itself(self) -> None:
        self._run(b"mkdir /tmp/d")
        self.assertEqual(
            self._run(b"mv /tmp/d /tmp/d"),
            b"mv: cannot move '/tmp/d' to a subdirectory of itself, '/tmp/d/d'\n"
            + PROMPT,
        )
        self.assertEqual(self._run(b"echo $?"), b"1\n" + PROMPT)
        self.assertTrue(self.proto.fs.isdir("/tmp/d"))

    def test_directory_into_its_own_subdirectory(self) -> None:
        self._run(b"mkdir /tmp/a")
        self._run(b"cd /tmp")
        self.assertEqual(
            self._run(b"mv a a/b"),
            b"mv: cannot move 'a' to a subdirectory of itself, 'a/b'\n"
            + b"root@unitTest:/tmp# ",
        )
        self.assertTrue(self.proto.fs.isdir("/tmp/a"))

    def test_root_into_a_subdirectory(self) -> None:
        self.assertEqual(
            self._run(b"mv / /tmp/x"),
            b"mv: cannot move '/' to a subdirectory of itself, '/tmp/x'\n" + PROMPT,
        )
        self.assertTrue(self.proto.fs.exists("/etc/passwd"))

    def test_destination_under_a_regular_file(self) -> None:
        self._run(b"touch /tmp/f")
        self.assertEqual(
            self._run(b"mv /tmp/f /tmp/f/g"),
            b"mv: cannot stat '/tmp/f/g': Not a directory\n" + PROMPT,
        )
        self.assertTrue(self.proto.fs.isfile("/tmp/f"))

    def test_missing_source_is_reported_before_the_destination(self) -> None:
        self._run(b"touch /tmp/f")
        self.assertEqual(
            self._run(b"mv /tmp/nonexist /tmp/f/g"),
            b"mv: cannot stat '/tmp/nonexist': No such file or directory\n" + PROMPT,
        )

    def test_trailing_slash_on_the_source(self) -> None:
        self._run(b"mkdir /tmp/d")
        self.assertEqual(
            self._run(b"mv /tmp/d/ /tmp/d/"),
            b"mv: cannot move '/tmp/d/' to a subdirectory of itself, '/tmp/d/d'\n"
            + PROMPT,
        )

    def test_directory_with_trailing_slash_moves_under_its_name(self) -> None:
        self._run(b"mkdir /tmp/y /tmp/z")
        self.assertEqual(self._run(b"mv /tmp/y/ /tmp/z/"), PROMPT)
        self.assertTrue(self.proto.fs.isdir("/tmp/z/y"))
        self.assertEqual(self.proto.fs.listdir("/tmp/z"), ["y"])

    def test_other_sources_are_still_moved(self) -> None:
        self._run(b"mkdir /tmp/a /tmp/b")
        self.assertEqual(
            self._run(b"mv /tmp/a /tmp/b /tmp/a"),
            b"mv: cannot move '/tmp/a' to a subdirectory of itself, '/tmp/a/a'\n"
            + PROMPT,
        )
        self.assertTrue(self.proto.fs.isdir("/tmp/a/b"))
        self.assertFalse(self.proto.fs.exists("/tmp/b"))

    def test_sibling_with_a_common_prefix_is_moved(self) -> None:
        self._run(b"mkdir /tmp/a")
        self.assertEqual(self._run(b"mv /tmp/a /tmp/ab"), PROMPT)
        self.assertTrue(self.proto.fs.isdir("/tmp/ab"))
        self.assertEqual(self._run(b"echo alive"), b"alive\n" + PROMPT)


if __name__ == "__main__":
    unittest.main()
