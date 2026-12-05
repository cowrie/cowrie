# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: What the expansions of one command produce together is bounded, so
# ABOUTME: a variable that refers to itself cannot double without end.

from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.shell.bashparse import MAX_EXPANSION_SIZE
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "
ERROR = b"-bash: xmalloc: cannot allocate "
# Half the limit plus one: two of these together are past it.
HALF = MAX_EXPANSION_SIZE // 2 + 1


class ExpansionSizeTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, line: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line.encode())
        value = bytes(self.tr.value())
        self.assertTrue(value.endswith(PROMPT), value[-200:])
        return value[: -len(PROMPT)]

    def _set_x(self, size: int) -> None:
        self.proto.cmdstack[0].environ["x"] = "a" * size

    def test_doubling_stops_at_the_limit(self) -> None:
        line = "x=aaaaaaaaaaaaaaaa" + "; x=$x$x" * 20 + "; echo ${#x}"
        output = self._run(line)
        self.assertIn(ERROR, output)
        self.assertTrue(output.endswith(f"{MAX_EXPANSION_SIZE}\n".encode()))

    def test_quoted_expansion_is_counted(self) -> None:
        self._set_x(HALF)
        self.assertTrue(self._run('y="$x$x"; echo ${#y}').startswith(ERROR))

    def test_here_document_expansion_is_counted(self) -> None:
        self._set_x(HALF)
        self.assertTrue(self._run("cat <<EOF\n$x$x\nEOF").startswith(ERROR))

    def test_expansion_within_the_limit_is_whole(self) -> None:
        self._set_x(MAX_EXPANSION_SIZE // 2)
        self.assertEqual(
            self._run('y="$x$x"; echo ${#y}'), f"{MAX_EXPANSION_SIZE}\n".encode()
        )

    def test_long_literal_text_is_not_counted(self) -> None:
        """Literal text is bounded by the input limits, not by this one."""
        body = "b" * 2000
        self.assertEqual(self._run(f"echo {body}"), f"{body}\n".encode())


if __name__ == "__main__":
    unittest.main()
