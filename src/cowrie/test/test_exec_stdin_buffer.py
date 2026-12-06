# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests that raw stdin on an SSH exec channel is not buffered a second
# ABOUTME: time on the protocol, where it grew byte by byte at quadratic cost.

from __future__ import annotations

import os
import tempfile
import unittest

from twisted.internet.protocol import connectionDone

from cowrie.commands import scp
from cowrie.insults import insults
from cowrie.shell import protocol
from cowrie.test.eventcapture import CaptureSink, events_of, make_exec_transport
from cowrie.test.fake_server import FakeAvatar, FakeServer

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"
_DOWNLOAD_DIR = tempfile.mkdtemp(prefix="cowrie_exec_stdin_buffer_")
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = _DOWNLOAD_DIR

# An SSH channel delivers data in packets of at most 32 KiB.
PACKET = 32768


class ExecStdinBufferTests(unittest.TestCase):
    """An upload over an exec channel is stored once, in the stdin log."""

    def setUp(self) -> None:
        # Class-level paths are read from config at import time, so another
        # test module importing these classes first can pin them elsewhere.
        patches = (
            (insults.LoggingServerProtocol, "downloadPath"),
            (scp.Command_scp, "download_path"),
            (scp.Command_scp, "download_path_uniq"),
        )
        for cls, name in patches:
            saved = getattr(cls, name)
            setattr(cls, name, _DOWNLOAD_DIR)
            self.addCleanup(setattr, cls, name, saved)

    def test_scp_upload_is_not_kept_on_the_protocol(self) -> None:
        """A 1 MiB `scp -t` push arrives complete and leaves no copy of the
        stream on the exec protocol."""
        body = os.urandom(1 << 20)
        framed = b"C0755 %d dhpcd\n" % len(body) + body + b"\x00"
        sink = CaptureSink()
        lsp = insults.LoggingServerProtocol(
            protocol.HoneyPotExecProtocol, FakeAvatar(FakeServer()), b"scp -t /tmp"
        )
        lsp.makeConnection(make_exec_transport(sink))

        for i in range(0, len(framed), PACKET):
            lsp.dataReceived(framed[i : i + PACKET])
        buffered = getattr(lsp.terminalProtocol, "input_data", b"")
        lsp.eofReceived()
        lsp.connectionLost(connectionDone)

        self.assertEqual(buffered, b"")
        uploads = events_of(sink.events, "cowrie.session.file_upload")
        self.assertEqual(len(uploads), 1)
        with open(os.path.join(_DOWNLOAD_DIR, uploads[0]["shasum"]), "rb") as f:
            self.assertEqual(f.read(), body)

    def test_cat_redirect_still_receives_stdin(self) -> None:
        """`cat > file` reads its input from the stdin log, not from the
        protocol, so it still captures every byte."""
        payload = os.urandom(3 * PACKET + 17)
        avatar = FakeAvatar(FakeServer())
        lsp = insults.LoggingServerProtocol(
            protocol.HoneyPotExecProtocol, avatar, b"cat > /tmp/cowrietest"
        )
        lsp.makeConnection(make_exec_transport(CaptureSink()))

        for i in range(0, len(payload), PACKET):
            lsp.dataReceived(payload[i : i + PACKET])
        buffered = getattr(lsp.terminalProtocol, "input_data", b"")
        lsp.eofReceived()
        redir_files = list(avatar.server.fs.backing_files)
        try:
            self.assertEqual(buffered, b"")
            self.assertEqual(len(redir_files), 1)
            with open(redir_files[0], "rb") as f:
                self.assertEqual(f.read(), payload)
        finally:
            lsp.connectionLost(connectionDone)


if __name__ == "__main__":
    unittest.main()
