# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: "head -c N > file" in a shell without a pty must take the N bytes
# ABOUTME: that follow on the channel as the file, and the shell go on after them.

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from twisted.conch.ssh.session import SSHSessionProcessProtocol
from twisted.internet.protocol import connectionDone

from cowrie.shell.realm import HoneyPotRealm
from cowrie.shell.server import CowrieServer
from cowrie.shell.session import SSHSessionForCowrieUser
from cowrie.test.eventcapture import capture_eventlog, events_of
from cowrie.test.test_stderr_channel import FakeChannel, open_ssh_session

# Every byte value, and the ones a terminal would treat as keys: CR LF,
# CTRL-C, CTRL-D, DEL and an escape sequence.
PAYLOAD = bytes(range(256)) * 4 + b"\r\n\x03\x04\x7f\x1b[A" * 50


class HeadStdinUploadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.session, self.channel = open_ssh_session(pty=False)
        self.session.openShell(SSHSessionProcessProtocol(self.channel))
        assert self.session.protocol is not None
        self.addCleanup(self.session.protocol.connectionLost, connectionDone)

    def send(self, data: bytes, chunk: int = 700) -> None:
        assert self.session.protocol is not None
        for start in range(0, len(data), chunk):
            self.session.protocol.dataReceived(data[start : start + chunk])

    def file(self, path: str) -> bytes:
        assert self.session.protocol is not None
        shell = self.session.protocol.terminalProtocol
        contents: bytes = shell.fs.file_contents(path)
        return contents

    def test_the_counted_bytes_become_the_file(self) -> None:
        self.send(
            b"echo start\nhead -c %d > /tmp/up\n" % len(PAYLOAD)
            + PAYLOAD
            + b"wc -c < /tmp/up; echo end\n"
        )
        self.assertEqual(self.file("/tmp/up"), PAYLOAD)
        self.assertEqual(bytes(self.channel.stdout), b"start\n%d\nend\n" % len(PAYLOAD))
        self.assertEqual(bytes(self.channel.stderr), b"")

    def test_the_shell_counts_only_its_own_lines(self) -> None:
        self.send(b"head -c 4 > /tmp/f\nab\ncnosuch\n")
        self.assertEqual(self.file("/tmp/f"), b"ab\nc")
        self.assertEqual(
            bytes(self.channel.stderr), b"-bash: line 2: nosuch: command not found\n"
        )

    def test_end_of_input_keeps_what_came(self) -> None:
        self.send(b"head -c 100 > /tmp/short\nxyz")
        assert self.session.protocol is not None
        self.session.protocol.eofReceived()
        self.assertEqual(self.file("/tmp/short"), b"xyz")

    def test_zero_bytes_reads_nothing(self) -> None:
        self.send(b"head -c 0 > /tmp/empty\necho next\n")
        self.assertEqual(self.file("/tmp/empty"), b"")
        self.assertEqual(bytes(self.channel.stdout), b"next\n")


class HeadUploadStoredTests(unittest.TestCase):
    def test_the_file_is_stored_as_sent_when_the_connection_ends(self) -> None:
        download_dir = tempfile.mkdtemp(prefix="cowrie_head_upload_")
        patcher = mock.patch.dict(
            os.environ, {"COWRIE_HONEYPOT_DOWNLOAD_PATH": download_dir}
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        server = CowrieServer(HoneyPotRealm())
        server.initFileSystem("/root")
        channel = FakeChannel()
        avatar = SimpleNamespace(
            server=server,
            uid=0,
            gid=0,
            username="root",
            home="/root",
            temporary=False,
            conn=channel.conn,
        )
        session = SSHSessionForCowrieUser(avatar)
        session.openShell(SSHSessionProcessProtocol(channel))
        assert session.protocol is not None
        payload = PAYLOAD * 200
        data = b"head -c %d > /tmp/up\n" % len(payload) + payload + b"echo after\n"
        for start in range(0, len(data), 32768):
            session.protocol.dataReceived(data[start : start + 32768])
        session.protocol.connectionLost(connectionDone)

        events, dispatched = capture_eventlog()
        server.logout(events)

        self.assertEqual(bytes(channel.stdout), b"after\n")
        shasums = [
            event["shasum"]
            for event in events_of(dispatched, "cowrie.session.file_download")
        ]
        self.assertIn(hashlib.sha256(payload).hexdigest(), shasums)


class HeadOnAPtyTests(unittest.TestCase):
    """With a pty the terminal's line discipline stays in between."""

    def test_pty_input_is_not_taken_raw(self) -> None:
        session, channel = open_ssh_session(pty=True)
        session.openShell(SSHSessionProcessProtocol(channel))
        self.assertIn(b"# ", bytes(channel.stdout))
        assert session.protocol is not None
        self.addCleanup(session.protocol.connectionLost, connectionDone)
        session.protocol.dataReceived(b"head -c 3 > /tmp/p\rabc")
        head = session.protocol.terminalProtocol.cmdstack[-1]
        self.assertEqual(head.raw_data, bytearray())


if __name__ == "__main__":
    unittest.main()
