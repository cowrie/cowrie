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
FAILSAFE = b"rm: use --no-preserve-root to override this failsafe\n"


class ShellRmRootTests(unittest.TestCase):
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

    def test_recursive_rm_of_root_is_refused(self) -> None:
        self.assertEqual(
            self._run(b"rm -rf /"),
            b"rm: it is dangerous to operate recursively on '/'\n" + FAILSAFE + PROMPT,
        )
        self.assertEqual(self._run(b"echo $?"), b"1\n" + PROMPT)
        self.assertTrue(self.proto.fs.exists("/etc/passwd"))

    def test_double_slash_is_refused_as_root(self) -> None:
        self.assertEqual(
            self._run(b"rm -r //"),
            b"rm: it is dangerous to operate recursively on '//' (same as '/')\n"
            + FAILSAFE
            + PROMPT,
        )

    def test_dot_and_dot_dot_are_refused(self) -> None:
        for path in (b"/tmp/..", b"/.", b"/tmp/."):
            with self.subTest(path=path):
                self.assertEqual(
                    self._run(b"rm -rf " + path),
                    b"rm: refusing to remove '.' or '..' directory: skipping '"
                    + path
                    + b"'\n"
                    + PROMPT,
                )
        self.assertTrue(self.proto.fs.isdir("/tmp"))

    def test_dot_in_the_current_directory_is_refused(self) -> None:
        self._run(b"cd /tmp")
        self.assertEqual(
            self._run(b"rm -rf ."),
            b"rm: refusing to remove '.' or '..' directory: skipping '.'\n"
            + b"root@unitTest:/tmp# ",
        )
        self.assertTrue(self.proto.fs.isdir("/tmp"))

    def test_preserve_root_option_is_accepted(self) -> None:
        self.assertEqual(
            self._run(b"rm -rf --preserve-root /"),
            b"rm: it is dangerous to operate recursively on '/'\n" + FAILSAFE + PROMPT,
        )

    def test_other_operands_are_still_removed(self) -> None:
        self._run(b"touch /tmp/victim")
        self._run(b"rm -rf / /tmp/victim")
        self.assertFalse(self.proto.fs.exists("/tmp/victim"))
        self.assertTrue(self.proto.fs.exists("/etc/passwd"))

    def test_no_preserve_root_empties_root(self) -> None:
        self.assertEqual(self._run(b"rm -rf --no-preserve-root /"), PROMPT)
        self.assertEqual(self.proto.fs.listdir("/"), [])
        self.assertEqual(self._run(b"echo alive"), b"alive\n" + PROMPT)

    def test_capital_r_is_recursive(self) -> None:
        self._run(b"mkdir /tmp/dir")
        self.assertEqual(self._run(b"rm -R /tmp/dir"), PROMPT)
        self.assertFalse(self.proto.fs.exists("/tmp/dir"))
        self.assertEqual(
            self._run(b"rm -Rf /"),
            b"rm: it is dangerous to operate recursively on '/'\n" + FAILSAFE + PROMPT,
        )

    def test_repeated_trailing_slashes_are_shown_as_one(self) -> None:
        self.assertEqual(
            self._run(b"rm -r ///"),
            b"rm: it is dangerous to operate recursively on '/'\n" + FAILSAFE + PROMPT,
        )
        self.assertEqual(
            self._run(b"rm /tmp///"),
            b"rm: cannot remove '/tmp/': Is a directory\n" + PROMPT,
        )
        self.assertEqual(
            self._run(b"rm -r /tmp/.///"),
            b"rm: refusing to remove '.' or '..' directory: skipping '/tmp/./'\n"
            + PROMPT,
        )
        self.assertEqual(
            self._run(b"rm /nosuch//"),
            b"rm: cannot remove '/nosuch/': No such file or directory\n" + PROMPT,
        )

    def test_empty_operand_is_a_missing_file(self) -> None:
        self._run(b"cd /tmp")
        self.assertEqual(
            self._run(b"rm -r ''"),
            b"rm: cannot remove '': No such file or directory\n"
            + b"root@unitTest:/tmp# ",
        )
        self.assertEqual(self._run(b"echo $?"), b"1\nroot@unitTest:/tmp# ")
        self.assertTrue(self.proto.fs.isdir("/tmp"))

    def test_empty_operand_is_ignored_with_force(self) -> None:
        self._run(b"cd /tmp")
        self.assertEqual(self._run(b"rm -rf ''"), b"root@unitTest:/tmp# ")
        self.assertEqual(self._run(b"echo $?"), b"0\nroot@unitTest:/tmp# ")
        self.assertTrue(self.proto.fs.isdir("/tmp"))


if __name__ == "__main__":
    unittest.main()
