# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Asserts that the shell, session, SFTP, and LLM layers dispatch
# ABOUTME: their events through the session EventLog with bound identity.

from __future__ import annotations

import os
import tempfile
import unittest
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock, patch

from twisted.conch.ssh.filetransfer import FXF_CREAT, FXF_WRITE

from cowrie.shell import honeypot
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.eventcapture import capture_eventlog, events_of
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.mkdtemp(
    prefix="cowrie_shell_events_"
)
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"


class ShellEventTests(unittest.TestCase):
    """The interactive shell's command events carry the bound identity."""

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

    def test_command_input_event(self) -> None:
        self.proto.lineReceived(b"echo hello")
        events = events_of(self.tr.dispatchedEvents, "cowrie.command.input")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["input"], "echo hello")
        self.assertEqual(events[0]["message"], "CMD: echo hello")
        self.assertEqual(events[0]["session"], "test-suite")

    def test_command_failed_event(self) -> None:
        self.proto.lineReceived(b"nosuchcommand --foo")
        events = events_of(self.tr.dispatchedEvents, "cowrie.command.failed")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["input"], "nosuchcommand --foo")
        self.assertEqual(events[0]["session"], "test-suite")

    def test_command_found_log_is_single_line(self) -> None:
        logger = MagicMock()
        with patch.object(honeypot.HoneyPotShell, "_log", logger):
            self.proto.lineReceived(b'x=$(cat /etc/passwd); echo "$x"')
        found = [
            call
            for call in logger.info.call_args_list
            if call.args[:1] == ("Command found: {input}",)
        ]
        self.assertTrue(any("root:x:0:0" in c.kwargs["input"] for c in found))
        for call in found:
            self.assertNotIn("\n", call.kwargs["input"])
            self.assertNotIn("\r", call.kwargs["input"])

    def test_command_found_log_is_bounded(self) -> None:
        # An argument expanded from a command substitution can be far
        # longer than the line that was typed; the diagnostic log must not
        # duplicate all of it.
        logger = MagicMock()
        with patch.object(honeypot.HoneyPotShell, "_log", logger):
            self.proto.lineReceived(f'a=$(echo {"A" * 500}); echo "$a$a$a$a"'.encode())
        found = [
            call.kwargs["input"]
            for call in logger.info.call_args_list
            if call.args[:1] == ("Command found: {input}",)
        ]
        # The substitution's own echo is logged too; the outer echo, whose
        # argument is the expanded value, is the longer of the two.
        echo = max((text for text in found if text.startswith("echo ")), key=len)
        self.assertLessEqual(len(echo), honeypot.MAX_LOGGED_COMMAND + 40)
        self.assertIn("more characters]", echo)

    def test_command_failed_event_is_bounded(self) -> None:
        self.proto.lineReceived(
            f'a=$(echo {"B" * 500}); nosuchcommand "$a$a$a$a"'.encode()
        )
        events = events_of(self.tr.dispatchedEvents, "cowrie.command.failed")
        self.assertEqual(len(events), 1)
        self.assertTrue(events[0]["input"].startswith("nosuchcommand BBB"))
        self.assertLessEqual(len(events[0]["input"]), honeypot.MAX_LOGGED_COMMAND + 40)
        self.assertIn("more characters]", events[0]["input"])
        self.assertLessEqual(
            len(events[0]["message"]), honeypot.MAX_LOGGED_COMMAND + 60
        )

    def test_command_found_log_escapes_terminal_controls(self) -> None:
        # ESC, BEL, a C1 control, and the Unicode line breaks NEL, LS and PS,
        # each sent raw inside a quoted argument.
        sent = 'echo "a\x1b[2J\x07\x9b\x85\u2028\u2029b"'
        logger = MagicMock()
        with patch.object(honeypot.HoneyPotShell, "_log", logger):
            self.proto.lineReceived(sent.encode())
        found = [
            call.kwargs["input"]
            for call in logger.info.call_args_list
            if call.args[:1] == ("Command found: {input}",)
        ]
        self.assertEqual(found, [r"echo a\x1b[2J\x07\x9b\x85\u2028\u2029b"])


class SingleLineCommandTests(unittest.TestCase):
    def test_escapes_cr_lf_and_crlf(self) -> None:
        self.assertEqual(honeypot._single_line("a\r\nb\rc\nd"), r"a\r\nb\rc\nd")
        self.assertEqual(honeypot._single_line("plain"), "plain")

    def test_bounds_long_command_and_reports_omitted_count(self) -> None:
        command = "echo " + "x" * (honeypot.MAX_LOGGED_COMMAND + 100)
        result = honeypot._single_line(command)
        self.assertTrue(result.startswith("echo xxx"))
        self.assertTrue(result.endswith("... [105 more characters]"))
        self.assertLessEqual(len(result), honeypot.MAX_LOGGED_COMMAND + 40)

    def test_command_at_the_limit_is_not_truncated(self) -> None:
        command = "x" * honeypot.MAX_LOGGED_COMMAND
        self.assertEqual(honeypot._bounded_command(command), command)
        self.assertEqual(honeypot._single_line(command), command)


class SessionParamsEventTests(unittest.TestCase):
    def test_session_params_dispatched_on_connection(self) -> None:
        proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        try:
            events = events_of(tr.dispatchedEvents, "cowrie.session.params")
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["arch"], "linux-x64-lsb")
            self.assertEqual(events[0]["session"], "test-suite")
        finally:
            proto.connectionLost()


class ClientSizeEventTests(unittest.TestCase):
    """getPty dispatches the client's terminal size on both session types."""

    def make_session(self, sessionclass: type) -> tuple[Any, list[dict[str, Any]]]:
        events, dispatched = capture_eventlog(session="test-suite", src_ip="1.1.1.1")
        server = FakeServer()
        avatar = SimpleNamespace(
            server=server,
            uid=0,
            gid=0,
            username="root",
            home="/root",
            temporary=False,
            conn=SimpleNamespace(transport=SimpleNamespace(events=events)),
        )
        return sessionclass(avatar), dispatched

    def assert_client_size_event(self, session: Any, dispatched: list[Any]) -> None:
        session.getPty(b"xterm", (24, 80, 0, 0), None)
        events = events_of(dispatched, "cowrie.client.size")
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["width"], 80)
        self.assertEqual(events[0]["height"], 24)
        self.assertEqual(events[0]["session"], "test-suite")

    def test_shell_session_client_size_event(self) -> None:
        from cowrie.shell.session import SSHSessionForCowrieUser

        session, dispatched = self.make_session(SSHSessionForCowrieUser)
        self.assert_client_size_event(session, dispatched)

    def test_llm_session_client_size_event(self) -> None:
        from cowrie.llm.session import SSHSessionForCowrieUser

        session, dispatched = self.make_session(SSHSessionForCowrieUser)
        self.assert_client_size_event(session, dispatched)


class SftpUploadEventTests(unittest.TestCase):
    def test_sftp_upload_dispatches_file_upload(self) -> None:
        from cowrie.shell import fs
        from cowrie.shell.filetransfer import SFTPServerForCowrieUser

        events, dispatched = capture_eventlog(session="test-suite", src_ip="1.1.1.1")
        server = SFTPServerForCowrieUser.__new__(SFTPServerForCowrieUser)
        server.fs = fs.HoneyPotFilesystem("linux-x64-lsb", "/root")
        server.fs.events = events
        server.avatar = SimpleNamespace(home="/root")

        handle = server.openFile("/root/payload.bin", FXF_WRITE | FXF_CREAT, {})
        handle.writeChunk(0, b"malicious payload")
        handle.close()

        uploads = events_of(dispatched, "cowrie.session.file_upload")
        self.assertEqual(len(uploads), 1)
        self.assertEqual(uploads[0]["filename"], "payload.bin")
        self.assertEqual(uploads[0]["session"], "test-suite")
        self.assertIn("shasum", uploads[0])


class LlmCommandInputEventTests(unittest.TestCase):
    def test_llm_command_input_event(self) -> None:
        from cowrie.llm import protocol as llmprotocol

        proto = llmprotocol.HoneyPotBaseProtocol(FakeAvatar(FakeServer()))
        proto._process_command_with_llm = lambda command: None  # type: ignore[method-assign]
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        try:
            tr.clear()
            proto.lineReceived(b"uname -a")
            events = events_of(tr.dispatchedEvents, "cowrie.command.input")
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["input"], "uname -a")
            self.assertEqual(events[0]["session"], "test-suite")
        finally:
            proto.connectionLost(None)
