# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: A session channel holds back output the client's window has no room
# ABOUTME: for; how much it holds is bounded.

from __future__ import annotations

import unittest
from unittest.mock import MagicMock

from twisted.conch.ssh.connection import EXTENDED_DATA_STDERR

from cowrie.ssh.session import MAX_PENDING_OUTPUT, HoneyPotSSHSession


def _session(window: int) -> HoneyPotSSHSession:
    conn = MagicMock()
    s = HoneyPotSSHSession(remoteWindow=window, remoteMaxPacket=32768, conn=conn)
    s._log = MagicMock()
    return s


def _held(s: HoneyPotSSHSession) -> int:
    """Bytes the channel holds back, on stdout and stderr together."""
    return len(s.buf) + sum(len(data) for _, data in s.extBuf)


def _sent(s: HoneyPotSSHSession) -> bytes:
    return b"".join(c.args[1] for c in s.conn.sendData.call_args_list)  # type: ignore[union-attr]


class PendingOutputTests(unittest.TestCase):
    def test_output_beyond_the_window_is_held_up_to_the_limit(self) -> None:
        s = _session(window=0)
        chunk = b"x" * 65536
        for _ in range(2 * MAX_PENDING_OUTPUT // len(chunk)):
            s.write(chunk)
        self.assertEqual(len(s.buf), MAX_PENDING_OUTPUT)

    def test_one_large_write_is_held_up_to_the_limit(self) -> None:
        s = _session(window=1000)
        s.write(b"y" * (2 * MAX_PENDING_OUTPUT))
        self.assertEqual(len(_sent(s)), 1000)
        self.assertEqual(len(s.buf), MAX_PENDING_OUTPUT)

    def test_held_output_is_sent_in_order_when_the_window_opens(self) -> None:
        s = _session(window=4)
        s.write(b"abcdef")
        s.write(b"ghij")
        self.assertEqual(_sent(s), b"abcd")
        s.addWindowBytes(100)
        self.assertEqual(_sent(s), b"abcdefghij")
        self.assertFalse(s.buf)

    def test_stderr_beyond_the_window_is_held_up_to_the_limit(self) -> None:
        """Without a pty, stderr goes on the channel's extended data stream,
        which Twisted holds in a buffer of its own."""
        s = _session(window=0)
        chunk = b"e" * 65536
        for _ in range(2 * MAX_PENDING_OUTPUT // len(chunk)):
            s.writeExtended(EXTENDED_DATA_STDERR, chunk)
        self.assertEqual(_held(s), MAX_PENDING_OUTPUT)

    def test_one_large_stderr_write_is_held_up_to_the_limit(self) -> None:
        s = _session(window=1000)
        s.writeExtended(EXTENDED_DATA_STDERR, b"e" * (2 * MAX_PENDING_OUTPUT))
        self.assertEqual(_held(s), MAX_PENDING_OUTPUT)

    def test_stdout_and_stderr_share_the_limit(self) -> None:
        s = _session(window=0)
        s.write(b"o" * MAX_PENDING_OUTPUT)
        s.writeExtended(EXTENDED_DATA_STDERR, b"e" * MAX_PENDING_OUTPUT)
        s.write(b"o" * MAX_PENDING_OUTPUT)
        self.assertEqual(_held(s), MAX_PENDING_OUTPUT)

    def test_held_stderr_is_sent_when_the_window_opens(self) -> None:
        s = _session(window=2)
        s.writeExtended(EXTENDED_DATA_STDERR, b"err")
        s.writeExtended(EXTENDED_DATA_STDERR, b"or")
        s.addWindowBytes(100)
        sent = b"".join(c.args[2] for c in s.conn.sendExtendedData.call_args_list)  # type: ignore[union-attr]
        self.assertEqual(sent, b"error")
        self.assertFalse(s.extBuf)


if __name__ == "__main__":
    unittest.main()
