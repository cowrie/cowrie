# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for scp file uploads over the SSH exec channel.
# ABOUTME: Verifies SCP wire framing is decoded so saved files hold only content.

from __future__ import annotations

import os
import tempfile
import unittest
from typing import Any
from unittest import mock

from twisted.internet.protocol import connectionDone

from cowrie.commands import scp
from cowrie.core import artifact
from cowrie.insults import insults
from cowrie.shell import protocol
from cowrie.test.eventcapture import CaptureSink, make_exec_transport
from cowrie.test.fake_server import FakeAvatar, FakeServer

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"
_DOWNLOAD_DIR = tempfile.mkdtemp(prefix="cowrie_scp_exec_")
# Temp backing files land wherever config points when they are created.
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = _DOWNLOAD_DIR

# Class-level download paths are read from config at import time, so another
# test module importing these classes first can pin them elsewhere. Force them
# to this module's scratch directory regardless of import order.
insults.LoggingServerProtocol.downloadPath = _DOWNLOAD_DIR
scp.Command_scp.download_path = _DOWNLOAD_DIR
scp.Command_scp.download_path_uniq = _DOWNLOAD_DIR


def run_exec_scp_push(
    framed_stdin: bytes,
    chunk_size: int = 0,
    fs_newcount: int | None = None,
    command: bytes = b"scp -t /tmp",
    avatar: FakeAvatar | None = None,
) -> tuple[list[bytes], list[dict[str, Any]]]:
    """Drive a full exec-channel `scp -t` push.

    The SCP-framed bytes are delivered after the command has started, exactly as
    the SSH channel delivers them, then a channel EOF and connection close. A
    non-zero chunk_size splits the stdin across multiple dataReceived calls, as
    happens for a large transfer. fs_newcount pre-loads the filesystem's
    new-file counter to drive it over its quota. command is the exec command
    line; pass avatar to inspect its filesystem afterwards. Returns the
    contents of every saved download file and the captured events.
    """
    sink = CaptureSink()
    if avatar is None:
        avatar = FakeAvatar(FakeServer())
    if fs_newcount is not None:
        avatar.server.fs.newcount = fs_newcount

    lsp = insults.LoggingServerProtocol(protocol.HoneyPotExecProtocol, avatar, command)
    lsp.makeConnection(make_exec_transport(sink))

    live_stdinlog = lsp.stdinlogFile
    if chunk_size:
        for i in range(0, len(framed_stdin), chunk_size):
            lsp.dataReceived(framed_stdin[i : i + chunk_size])
    else:
        lsp.dataReceived(framed_stdin)
    lsp.eofReceived()
    lsp.connectionLost(connectionDone)
    events = sink.events

    saved = []
    for name in os.listdir(_DOWNLOAD_DIR):
        full = os.path.join(_DOWNLOAD_DIR, name)
        if full == live_stdinlog or not os.path.isfile(full):
            continue
        with open(full, "rb") as f:
            saved.append(f.read())
    return saved, events


class ScpExecPushTests(unittest.TestCase):
    """An scp push over the exec channel must be saved as just its content."""

    def setUp(self) -> None:
        for name in os.listdir(_DOWNLOAD_DIR):
            full = os.path.join(_DOWNLOAD_DIR, name)
            if os.path.isfile(full):
                os.remove(full)

    def test_exec_scp_push_strips_header(self) -> None:
        """The SCP `C<mode> <size> <name>` header must not survive into the save.

        The exec channel delivers stdin after the command starts, so EOF must
        reach the running scp command rather than firing on an empty stdin log.
        """
        body = b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + b"PAYLOAD-BODY"
        framed = b"C0755 %d binary\n" % len(body) + body + b"\x00"

        saved, _events = run_exec_scp_push(framed)

        self.assertTrue(saved, "scp push saved no file at all")
        for content in saved:
            self.assertFalse(
                content.startswith(b"C0"), "SCP header leaked into saved file"
            )
            self.assertIn(body, content)

    def test_exec_scp_push_saves_exact_body(self) -> None:
        """The saved file is exactly the uploaded bytes: header and trailing
        ACK byte both removed, declared size honoured."""
        body = b"\x7fELF\x01\x01\x01" + b"\x00" * 9 + b"PAYLOAD-BODY"
        framed = b"C0755 %d binary\n" % len(body) + body + b"\x00"

        saved, _events = run_exec_scp_push(framed)

        self.assertEqual(saved, [body])

    def test_exec_scp_push_emits_file_upload(self) -> None:
        """A decoded scp push is reported as an upload, not a raw stdin
        download, and the honeyfs is updated to serve the content."""
        body = b"scp-uploaded-content\n"
        framed = b"C0644 %d payload\n" % len(body) + body + b"\x00"

        _saved, events = run_exec_scp_push(framed)

        eventids = [e.get("eventid") for e in events]
        self.assertIn("cowrie.session.file_upload", eventids)
        self.assertNotIn("cowrie.session.file_download", eventids)

    def test_exec_scp_push_chunked_transfer(self) -> None:
        """A push split across many dataReceived calls is reassembled and
        decodes to the exact body, with the declared size honoured across
        chunk boundaries (the header, body and ACK span several chunks)."""
        body = (b"\x7fELF" + bytes(range(256))) * 64
        framed = b"C0644 %d big.bin\n" % len(body) + body + b"\x00"

        saved, _events = run_exec_scp_push(framed, chunk_size=1024)

        self.assertEqual(saved, [body])

    def test_exec_scp_push_into_forbidden_path_does_not_crash(self) -> None:
        """A crafted filename that traverses into a protected path (/proc) must
        be refused cleanly, not raise out of the EOF handler."""
        body = b"x"
        framed = b"C0644 %d ../../../proc/evil\n" % len(body) + body + b"\x00"

        saved, _events = run_exec_scp_push(framed)

        self.assertEqual(saved, [])

    def test_exec_scp_push_under_a_file_does_not_crash(self) -> None:
        body = b"x"
        framed = b"C0644 %d evil\n" % len(body) + body + b"\x00"

        saved, events = run_exec_scp_push(framed, command=b"scp -t /bin/ls/x")

        self.assertEqual(saved, [])
        self.assertNotIn(
            "cowrie.session.file_upload", [e.get("eventid") for e in events]
        )

    def test_exec_scp_push_over_fs_quota_does_not_crash(self) -> None:
        """When the virtual filesystem is at its new-file quota, mkfile cannot
        create the honeyfs entry. The upload content must still be captured and
        the honeyfs update skipped, not raise out of the EOF handler."""
        body = b"quota-test\n"
        framed = b"C0644 %d quota.bin\n" % len(body) + body + b"\x00"

        saved, events = run_exec_scp_push(framed, fs_newcount=10001)

        self.assertEqual(saved, [body])
        self.assertIn("cowrie.session.file_upload", [e.get("eventid") for e in events])


class ScpExecTargetTests(unittest.TestCase):
    """`scp -t TARGET` stores the upload where OpenSSH's sink would."""

    def setUp(self) -> None:
        for name in os.listdir(_DOWNLOAD_DIR):
            full = os.path.join(_DOWNLOAD_DIR, name)
            if os.path.isfile(full):
                os.remove(full)

    def push(self, command: bytes) -> tuple[FakeAvatar, list[dict[str, Any]]]:
        avatar = FakeAvatar(FakeServer())
        body = b"\x7fELF-dropper"
        framed = b"C0755 %d hw\n" % len(body) + body + b"\x00"
        _saved, events = run_exec_scp_push(framed, command=command, avatar=avatar)
        return avatar, events

    def destfiles(self, events: list[dict[str, Any]]) -> list[str]:
        return [
            e["destfile"]
            for e in events
            if e.get("eventid") == "cowrie.session.file_upload"
        ]

    def test_target_file_is_used_as_the_file_name(self) -> None:
        """A target that is not an existing directory names the file itself,
        so a dropper's `scp -t /bin/x` followed by `/bin/x` finds it."""
        avatar, events = self.push(b"scp -t /bin/ncvoxyrolwfvbutzzbwnntfxwv")

        self.assertEqual(self.destfiles(events), ["/bin/ncvoxyrolwfvbutzzbwnntfxwv"])
        self.assertTrue(avatar.server.fs.isfile("/bin/ncvoxyrolwfvbutzzbwnntfxwv"))
        self.assertFalse(avatar.server.fs.exists("/root/hw"))

    def test_relative_target_file_resolves_from_cwd(self) -> None:
        avatar, events = self.push(b"scp -t payload")

        self.assertEqual(self.destfiles(events), ["/root/payload"])
        self.assertTrue(avatar.server.fs.isfile("/root/payload"))

    def test_target_directory_keeps_the_sent_name(self) -> None:
        avatar, events = self.push(b"scp -t /tmp")

        self.assertEqual(self.destfiles(events), ["/tmp/hw"])
        self.assertTrue(avatar.server.fs.isfile("/tmp/hw"))

    def test_directory_flag_keeps_the_sent_name(self) -> None:
        avatar, events = self.push(b"scp -d -t /tmp")

        self.assertEqual(self.destfiles(events), ["/tmp/hw"])
        self.assertTrue(avatar.server.fs.isfile("/tmp/hw"))


class ScpExecHardeningTests(unittest.TestCase):
    """Malformed or abusive SCP wire data must not crash the upload handler."""

    def setUp(self) -> None:
        for name in os.listdir(_DOWNLOAD_DIR):
            full = os.path.join(_DOWNLOAD_DIR, name)
            if os.path.isfile(full):
                os.remove(full)

    def test_oversized_filesize_header(self) -> None:
        """A filesize field longer than int()'s digit limit (~4300) must be
        treated as a malformed header, not raise ValueError out of the EOF
        handler."""
        framed = b"C0644 " + b"9" * 5000 + b" evil.txt\n" + b"x" * 16 + b"\x00"

        saved, _events = run_exec_scp_push(framed)

        self.assertEqual(saved, [])

    def test_non_octal_permissions_header(self) -> None:
        """The permissions regex admits non-octal digits; int('0999', 8) must
        be treated as a malformed header, not raise ValueError."""
        framed = b"C0999 1 f\n" + b"x\x00"

        saved, _events = run_exec_scp_push(framed)

        self.assertEqual(saved, [])

    def test_undecodable_filename_still_captured(self) -> None:
        """A filename that is not valid UTF-8 must not raise
        UnicodeDecodeError; the upload content is still captured."""
        body = b"payload"
        framed = b"C0644 %d \xff\xfe\n" % len(body) + body + b"\x00"

        saved, events = run_exec_scp_push(framed)

        self.assertEqual(saved, [body])
        self.assertIn("cowrie.session.file_upload", [e.get("eventid") for e in events])

    def test_upload_past_the_quota_is_discarded(self) -> None:
        """An upload that does not fit in download_quota_size is not stored
        and is reported as such."""
        body = b"payload"
        framed = b"C0644 %d f\n" % len(body) + body + b"\x00"

        with (
            mock.patch.object(artifact, "_stored_bytes", {}),
            mock.patch.dict(os.environ, {"COWRIE_HONEYPOT_DOWNLOAD_QUOTA_SIZE": "6"}),
        ):
            saved, events = run_exec_scp_push(framed)

        self.assertEqual(saved, [])
        self.assertEqual(
            [e["eventid"] for e in events if "file_upload" in e.get("eventid", "")],
            ["cowrie.session.file_upload.quota_exceeded"],
        )

    def test_max_files_per_session_caps_saves(self) -> None:
        """One session must not be able to force an unbounded number of real
        file writes by uploading many tiny files."""
        orig = scp.Command_scp.max_files_per_session
        scp.Command_scp.max_files_per_session = 3
        self.addCleanup(setattr, scp.Command_scp, "max_files_per_session", orig)

        framed = b"".join(
            b"C0644 1 f%d\n%d\x00" % (i, i)
            for i in range(10)  # distinct bodies
        )

        saved, _events = run_exec_scp_push(framed)

        self.assertEqual(len(saved), 3)

    def test_unwritable_download_path_does_not_crash(self) -> None:
        """A real filesystem error while saving the upload (download_path
        missing) must be handled, not raise OSError out of the EOF handler."""
        missing = os.path.join(_DOWNLOAD_DIR, "missing", "dir")

        framed = b"C0644 1 f\n" + b"x\x00"

        with mock.patch.object(
            scp, "temp_download_path", lambda prefix: os.path.join(missing, prefix)
        ):
            saved, events = run_exec_scp_push(framed)

        self.assertEqual(saved, [])
        self.assertNotIn(
            "cowrie.session.file_upload", [e.get("eventid") for e in events]
        )


if __name__ == "__main__":
    unittest.main()
