# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Tests for basename and dirname. The expected output is what GNU coreutils
9.1 on Debian 12 prints.
"""

from __future__ import annotations

import os
import unittest

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class BasenameDirnameTests(unittest.TestCase):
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
        out: bytes = self.tr.value()
        return out

    def test_basename(self) -> None:
        cases = {
            b"basename loader.sh": b"loader.sh\n",
            b"basename /tmp/loader.sh": b"loader.sh\n",
            b"basename /tmp/": b"tmp\n",
            b"basename /": b"/\n",
            b"basename //": b"/\n",
            b"basename ''": b"\n",
            b"basename a/b/": b"b\n",
        }
        for line, out in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.run_line(line), out + PROMPT)

    def test_basename_suffix(self) -> None:
        cases = {
            b"basename x.sh .sh": b"x\n",
            b"basename .sh .sh": b".sh\n",
            b"basename -s .sh a.sh b.sh": b"a\nb\n",
            b"basename --suffix=.c a.c": b"a\n",
            b"basename -a a/b c/d": b"b\nd\n",
            # options end at the first operand: -a is the suffix here
            b"basename x -a": b"x\n",
            b"basename -z a/b": b"b\0",
        }
        for line, out in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.run_line(line), out + PROMPT)

    def test_basename_errors(self) -> None:
        cases = {
            b"basename": b"basename: missing operand\n",
            b"basename a b c": b"basename: extra operand 'c'\n",
            b"basename -x a": b"basename: invalid option -- 'x'\n",
            b"basename --bogus a": b"basename: unrecognized option '--bogus'\n",
            b"basename -s": b"basename: option requires an argument -- 's'\n",
        }
        for line, err in cases.items():
            with self.subTest(line=line):
                self.assertEqual(
                    self.run_line(line + b"; echo $?"),
                    err + b"Try 'basename --help' for more information.\n1\n" + PROMPT,
                )

    def test_dirname(self) -> None:
        cases = {
            b"dirname loader.sh": b".\n",
            b"dirname /tmp/loader.sh": b"/tmp\n",
            b"dirname /tmp/": b"/\n",
            b"dirname /": b"/\n",
            b"dirname //": b"/\n",
            b"dirname a//b//": b"a\n",
            b"dirname ///a": b"/\n",
            b"dirname ''": b".\n",
            b"dirname a b/c": b".\nb\n",
            b"dirname -z a/b": b"a\0",
        }
        for line, out in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self.run_line(line), out + PROMPT)

    def test_dirname_errors(self) -> None:
        self.assertEqual(
            self.run_line(b"dirname; echo $?"),
            b"dirname: missing operand\n"
            b"Try 'dirname --help' for more information.\n1\n" + PROMPT,
        )

    def test_path_of_the_running_script(self) -> None:
        # A loader script names itself this way to delete itself at the end.
        # Without basename and dirname the path came out as "//".
        self.run_line(
            b'cd /tmp; echo \'_SELF="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"; echo $_SELF\' > loader.sh'
        )
        self.assertEqual(
            self.run_line(b"sh loader.sh"),
            b"/tmp/loader.sh\n" + PROMPT.replace(b"~", b"/tmp"),
        )
