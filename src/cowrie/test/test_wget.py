# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for cowrie/commands/wget.py, focused on artifact lifecycle.
# ABOUTME: Verifies that a failed download leaves no orphaned temp file behind.

from __future__ import annotations

import os
import tempfile
import time
import unittest
from typing import Any
from unittest import mock
from urllib.parse import urlparse

from twisted.internet import defer, error
from twisted.python.failure import Failure
from twisted.web.client import URI
from twisted.web.http_headers import Headers

from cowrie.commands.wget import Command_wget
from cowrie.core.artifact import Artifact
from cowrie.core.config import CowrieConfig
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.eventcapture import capture_events
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"


class WgetArtifactCleanupTests(unittest.TestCase):
    """A failed wget download must not leave an orphaned temp file behind."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()
        self.events = capture_events(self.proto)

        self.tmpdir = tempfile.mkdtemp()
        self._orig_artifact_dir = Artifact.artifactDir
        Artifact.artifactDir = self.tmpdir

    def tearDown(self) -> None:
        Artifact.artifactDir = self._orig_artifact_dir
        self.proto.connectionLost()
        for name in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    def test_embedded_ipv6_url_does_not_hang(self) -> None:
        # An IPv4-embedded IPv6 URL literal such as [::ffff:8.8.8.8] passes the
        # network guard (globally routable), so the download reaches the
        # outbound path. That path is IPv4-only, and the command must report the
        # network failure and exit rather than being orphaned on the cmdstack (a
        # session hang / DoS) until the session times out.
        self.proto.lineReceived(b"wget 'http://[::ffff:8.8.8.8]/'; echo rc=$?")
        out = self.tr.value()
        self.assertIn(
            b"rc=",
            out,
            "shell never resumed: the command hung instead of exiting",
        )
        self.assertIn(b"failed: Network is unreachable.", out)

    def test_ipv6_url_reports_network_unreachable(self) -> None:
        # Every IPv6 destination takes the same route as the embedded-IPv4 one
        # above: reported as unreachable, never as an unhandled error.
        self.proto.lineReceived(b"wget 'http://[2606:4700:4700::1111]/x'; echo rc=$?")
        out = self.tr.value()
        self.assertIn(b"failed: Network is unreachable.", out)
        self.assertIn(b"rc=", out)

    def test_ipv6_ftp_url_reports_network_unreachable(self) -> None:
        # The FTP transfer has its own connection path; an IPv6 host is just as
        # unreachable there, and must not leave the command waiting on a
        # connection attempt that can never succeed.
        self.proto.lineReceived(b"wget 'ftp://[2606:4700:4700::1111]/x'; echo rc=$?")
        out = self.tr.value()
        self.assertIn(b"failed: Network is unreachable.", out)
        self.assertIn(
            b"rc=",
            out,
            "shell never resumed: the command hung instead of exiting",
        )

    def test_malformed_port_does_not_hang(self) -> None:
        # Seen in production: a dropper built HOST=1.2.3.4:3001 and PORT=80
        # separately, producing a host part with a non-numeric port. urlparse's
        # .port raises ValueError rather than returning None.
        self.proto.lineReceived(b"wget -q 'http://1.2.3.4:3001:80/x'; echo rc=$?")
        self.assertIn(
            b"rc=",
            self.tr.value(),
            "shell never resumed: the command hung instead of exiting",
        )

    def test_out_of_range_port_does_not_hang(self) -> None:
        self.proto.lineReceived(b"wget -q 'http://1.2.3.4:99999/x'; echo rc=$?")
        self.assertIn(b"rc=", self.tr.value())

    def test_invalid_ipv6_brackets_do_not_hang(self) -> None:
        # urlparse() itself raises ValueError here, before .port is reached.
        self.proto.lineReceived(b"wget -q 'http://[::1/x'; echo rc=$?")
        self.assertIn(b"rc=", self.tr.value())

    def test_tcp_timeout_reports_connection_timed_out(self) -> None:
        # A TCP connect that times out yields TCPTimedOutError, built by the
        # reactor (so its Failure has no traceback frames). error() must report
        # a wget-style timeout message and exit cleanly, not fall through to the
        # CRITICAL "Unhandled wget error" branch that writes a bare newline
        # (issue #40335).
        cmd = Command_wget.__new__(Command_wget)
        cmd.protocol = self.proto
        writes: list[bytes] = []
        cmd.errorWritefn = lambda data: writes.append(data)
        cmd.exit = lambda code=None: None  # type: ignore[method-assign]
        cmd.url = b"http://192.0.2.1/file"
        cmd.host = "192.0.2.1"
        cmd.port = 80
        cmd.artifact = Artifact("wget-download")

        cmd.error(Failure(error.TCPTimedOutError()))

        self.assertIn(b"Connection timed out", b"".join(writes))

    def test_quiet_reports_no_failed_transfer(self) -> None:
        # GNU wget prints nothing with -q, also when the transfer fails; the
        # exit status alone tells. Seen on a sensor: `wget -qO /tmp/.a URL`
        # against a server that did not answer printed "cancel failed:
        # Operation timed out." into the session.
        for failure in (
            error.ConnectingCancelledError(None),
            error.TCPTimedOutError(),
            error.ConnectionDone(),
            error.DNSLookupError(),
        ):
            cmd = Command_wget.__new__(Command_wget)
            cmd.protocol = self.proto
            writes: list[bytes] = []
            cmd.errorWritefn = lambda data, writes=writes: writes.append(data)  # type: ignore[misc]
            cmd.exit = lambda code=None: None  # type: ignore[method-assign]
            cmd.url = b"http://192.0.2.1:8090/file"
            cmd.host = "192.0.2.1"
            cmd.port = 8090
            cmd.quiet = True
            cmd.artifact = Artifact("wget-download")

            cmd.error(Failure(failure))

            self.assertEqual(writes, [], type(failure).__name__)
            self.assertEqual(cmd.exit_code, 1)

    def test_ended_ftp_transfer_closes_control_and_reports_timeout(self) -> None:
        # For FTP, ending the artifact closes the control connection; FTPClient
        # then fails the retrieve with ConnectionLost. That must be reported as
        # the timeout it is, not as an unhandled error.
        cmd = Command_wget.__new__(Command_wget)
        cmd.protocol = self.proto
        writes: list[bytes] = []
        cmd.errorWritefn = lambda data: writes.append(data)
        cmd.exit = lambda code=None: None  # type: ignore[method-assign]
        cmd.url = b"ftp://192.0.2.1/file"
        cmd.host = "192.0.2.1"
        cmd.port = 21
        cmd.ftp_client = mock.Mock()
        cmd.artifact = Artifact("wget-download")
        cmd.artifact.on_abort = cmd.abort_transfer

        with mock.patch.object(cmd, "_log") as log:
            cmd.artifact.abort()
            cmd.error(Failure(error.ConnectionLost()))

        cmd.ftp_client.transport.abortConnection.assert_called_once_with()
        self.assertIn(b"Operation timed out", b"".join(writes))
        log.failure.assert_not_called()

    def test_failed_download_removes_temp_artifact(self) -> None:
        # Bypass HoneyPotCommand.__init__: its stdout/stderr wiring needs a
        # running process protocol (self.protocol.pp), which is irrelevant to
        # the artifact lifecycle under test here.
        cmd = Command_wget.__new__(Command_wget)
        cmd.protocol = self.proto
        cmd.errorWritefn = lambda _data: None
        cmd.exit = lambda code=None: None  # type: ignore[method-assign]  # process teardown is unrelated here
        cmd.url = b"http://no.such.host/file"
        cmd.host = "no.such.host"
        cmd.port = 80
        cmd.artifact = Artifact("wget-download")
        temp_filename = cmd.artifact.tempFilename
        self.assertTrue(os.path.exists(temp_filename))

        cmd.error(Failure(error.DNSLookupError()))

        self.assertFalse(
            os.path.exists(temp_filename),
            "failed download left an orphaned temp file behind",
        )
        self.assertEqual(os.listdir(self.tmpdir), [])

    def test_failed_download_emits_attributed_event(self) -> None:
        # error() runs in a deferred callback; the event it emits must carry
        # the session identity (bound on the EventLog) even though it fires
        # outside the transport's execution context.
        cmd = Command_wget.__new__(Command_wget)
        cmd.protocol = self.proto
        cmd.errorWritefn = lambda _data: None
        cmd.exit = lambda code=None: None  # type: ignore[method-assign]
        cmd.url = b"http://no.such.host/file"
        cmd.host = "no.such.host"
        cmd.port = 80
        cmd.artifact = Artifact("wget-download")

        cmd.error(Failure(error.DNSLookupError()))

        failed = [
            e
            for e in self.events
            if e["eventid"] == "cowrie.session.file_download.failed"
        ]
        self.assertEqual(len(failed), 1)
        self.assertEqual(failed[0]["session"], "test0000")
        self.assertEqual(failed[0]["url"], "http://no.such.host/file")

    def test_exit_removes_empty_artifact(self) -> None:
        # An aborted download (CTRL-C, size limit) reaches exit() with an empty
        # artifact; exit() must remove its temp file (#40216).
        cmd = Command_wget.__new__(Command_wget)
        cmd.protocol = self.proto
        cmd.exit_code = 0
        cmd.artifact = Artifact("wget-download")
        temp_filename = cmd.artifact.tempFilename
        self.assertTrue(os.path.exists(temp_filename))
        with mock.patch.object(HoneyPotCommand, "exit"):
            cmd.exit()
        self.assertFalse(
            os.path.exists(temp_filename),
            "early exit left an orphaned temp file behind",
        )

    def test_late_download_callbacks_after_exit_are_inert(self) -> None:
        # The command can exit while treq is still delivering the body (size
        # limit in collect(), CTRL-C). The late callbacks must not write to the
        # closed artifact, dispatch file_download events for a dead command, or
        # exit again.
        cmd = Command_wget.__new__(Command_wget)
        cmd.protocol = self.proto
        cmd.writefn = lambda _data: None
        cmd.errorWritefn = lambda _data: None
        cmd.exit_code = 0
        cmd.url = b"http://198.51.100.1/binary"
        cmd.host = "198.51.100.1"
        cmd.port = 80
        cmd.quiet = True
        cmd.started = time.time()
        cmd.artifact = Artifact("wget-download")
        self.proto.cmdstack.append(cmd)

        cmd.artifact.write(b"partial data")
        cmd.exit(130)  # CTRL-C while the transfer is still in flight

        cmd.collect(b"late chunk")
        cmd.collectioncomplete(None)
        cmd.error(Failure(error.ConnectionDone()))

        self.assertEqual(
            [
                ev
                for ev in self.events
                if str(ev.get("eventid", "")).startswith("cowrie.session.file_download")
            ],
            [],
            "late download callbacks reported events for an exited command",
        )


class WgetOutboundBindTests(unittest.TestCase):
    """Downloads must bind to the configured out_addr so they do not leak the
    honeypot's real interface IP (issue #752)."""

    def tearDown(self) -> None:
        CowrieConfig.remove_option("honeypot", "out_addr")

    def _captured_bind_address(self) -> Any:
        """Run httpDownload with the HTTP call stubbed and return the source
        address the connection it built would bind to."""
        cmd = Command_wget.__new__(Command_wget)
        cmd.wget_version = "1.21"
        captured: dict[str, Any] = {}

        def fake_get(url: str, agent: Any = None, **kwargs: Any) -> Any:
            captured["agent"] = agent
            return defer.succeed(mock.Mock(code=200, headers=Headers()))

        with (
            mock.patch("cowrie.core.download.treq.get", fake_get),
            mock.patch(
                "cowrie.core.download.resolve_allowed",
                lambda _host: defer.succeed("198.51.100.1"),
            ),
        ):
            cmd.httpDownload("http://198.51.100.1/x")

        endpoint = captured["agent"]._endpointFactory.endpointForURI(
            URI.fromBytes(b"http://198.51.100.1/x")
        )
        return endpoint._bindAddress

    def test_http_download_binds_agent_to_out_addr(self) -> None:
        CowrieConfig.set("honeypot", "out_addr", "127.0.0.1")
        self.assertEqual(self._captured_bind_address(), ("127.0.0.1", 0))

    def test_http_download_default_bind_is_wildcard(self) -> None:
        self.assertEqual(self._captured_bind_address(), ("0.0.0.0", 0))

    def test_ftp_download_binds_to_out_addr(self) -> None:
        CowrieConfig.set("honeypot", "out_addr", "127.0.0.1")
        cmd = Command_wget.__new__(Command_wget)
        cmd.host = "198.51.100.1"
        cmd.port = 21

        captured: dict[str, Any] = {}

        class FakeCreator:
            def __init__(self, *a: Any, **k: Any) -> None:
                pass

            def connectTCP(self, host: str, port: int, **kwargs: Any) -> Any:
                captured["bindAddress"] = kwargs.get("bindAddress")
                # A pending Deferred: capture the bind address without driving
                # the FTP callback chain (which would need a live client).
                return defer.Deferred()

        urldata = urlparse("ftp://198.51.100.1/dir/file")
        with mock.patch("cowrie.commands.wget.ClientCreator", FakeCreator):
            cmd.ftpDownload(urldata)

        self.assertEqual(captured["bindAddress"], ("127.0.0.1", 0))


class WgetStdoutOutputTests(unittest.TestCase):
    """wget -O- must stream the fetched body to stdout, like real wget."""

    PROMPT = b"root@unitTest:~# "
    BODY = b"fetched-body-bytes\n"

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()
        self.events = capture_events(self.proto)

        self.tmpdir = tempfile.mkdtemp()
        self._orig_artifact_dir = Artifact.artifactDir
        Artifact.artifactDir = self.tmpdir

    def tearDown(self) -> None:
        Artifact.artifactDir = self._orig_artifact_dir
        self.proto.connectionLost()
        for name in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    def _serve(self, line: bytes) -> None:
        """Run a wget line with treq stubbed to deliver BODY for any URL."""
        headers = Headers({b"content-type": [b"text/html"]})
        response = mock.Mock(length=len(self.BODY), code=200, phrase=b"OK")
        response.headers = headers

        def fake_get(url: str, agent: Any = None, **kwargs: Any) -> Any:
            return defer.succeed(response)

        def fake_collect(resp: Any, collector: Any) -> Any:
            collector(self.BODY)
            return defer.succeed(None)

        with (
            mock.patch("cowrie.core.download.treq.get", fake_get),
            mock.patch("cowrie.commands.wget.collect_body", fake_collect),
        ):
            self.proto.lineReceived(line)

    def test_dash_outfile_streams_body_to_stdout(self) -> None:
        self._serve(b"wget -qO- http://8.8.8.8/page\n")
        self.assertEqual(self.tr.value(), self.BODY + self.PROMPT)

    def test_dash_outfile_creates_no_honeyfs_file(self) -> None:
        self._serve(b"wget -qO- http://8.8.8.8/page\n")
        self.assertFalse(self.proto.fs.exists("/root/-"))
        self.assertFalse(self.proto.fs.exists("-"))

    def test_substitution_captures_dash_outfile_body(self) -> None:
        self._serve(b"echo got:$(wget -qO- http://8.8.8.8/page)\n")
        self.assertEqual(self.tr.value(), b"got:fetched-body-bytes\n" + self.PROMPT)
