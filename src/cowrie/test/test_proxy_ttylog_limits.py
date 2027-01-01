# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The proxies record TTY logs within ttylog_limit_size and
# ABOUTME: ttylog_min_free, as the emulated shell does.

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from typing import Any
from unittest import mock
from unittest.mock import MagicMock

from twisted.logger import capturedLogs, formatEvent

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

from cowrie.core import ttylog
from cowrie.ssh_proxy.protocols.exec_term import ExecTerm
from cowrie.ssh_proxy.protocols.term import Term

# The default ttylog_limit_size.
DEFAULT_LIMIT = 10485760
CHUNK = b"x" * 65536


class TTYLogDirectoryTests(unittest.TestCase):
    """A tty log directory removed while Cowrie runs is created again."""

    def test_open_creates_missing_directory(self) -> None:
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base)
        logfile = os.path.join(base, "tty", "day", "session.log")

        ttylog.ttylog_open(logfile, 0.0)

        self.assertTrue(os.path.isfile(logfile))


class ProxyTTYLogLimitTests(unittest.TestCase):
    """Whatever the backend sends is recorded; past ttylog_limit_size the
    proxy stops recording instead of filling the disk."""

    def setUp(self) -> None:
        self.ttylog_path = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ttylog_path)
        patcher = mock.patch.dict(
            os.environ, {"COWRIE_HONEYPOT_TTYLOG_PATH": self.ttylog_path}
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.ssh = MagicMock()
        self.ssh.server.events = None
        self.ssh.server.transportId = "t1"

    def _log_size(self) -> int:
        (name,) = os.listdir(self.ttylog_path)
        return os.path.getsize(os.path.join(self.ttylog_path, name))

    def _feed(self, channel: Any, total: int) -> None:
        for _ in range(total // len(CHUNK)):
            channel.parse_packet("[CLIENT]", CHUNK)

    def test_exec_channel_log_stops_at_the_limit(self) -> None:
        channel = ExecTerm("uuid", b"session", self.ssh, 1, b"cat /dev/zero")
        self._feed(channel, DEFAULT_LIMIT + 4 * len(CHUNK))
        self.assertLessEqual(self._log_size(), DEFAULT_LIMIT + 4096)

    def test_terminal_log_stops_at_the_limit(self) -> None:
        channel = Term("uuid", b"session", self.ssh, 1)
        self._feed(channel, DEFAULT_LIMIT + 4 * len(CHUNK))
        self.assertLessEqual(self._log_size(), DEFAULT_LIMIT + 4096)

    def test_no_log_when_space_is_short_at_the_start(self) -> None:
        """As in the emulated shell, a session that starts with less than
        ttylog_min_free available runs unrecorded."""
        with (
            mock.patch.object(ttylog.LimitedRecorder, "minFree", 1000),
            mock.patch("shutil.disk_usage", return_value=MagicMock(free=999)),
        ):
            channel = Term("uuid", b"session", self.ssh, 1)
            self._feed(channel, 2 * len(CHUNK))
            channel.channel_closed()
        self.assertEqual(os.listdir(self.ttylog_path), [])

    def test_session_runs_when_the_log_cannot_be_opened(self) -> None:
        with mock.patch.object(
            ttylog, "ttylog_open", side_effect=PermissionError("denied")
        ):
            channel = ExecTerm("uuid", b"session", self.ssh, 1, b"id")
        self._feed(channel, 2 * len(CHUNK))
        channel.channel_closed()
        self.assertEqual(os.listdir(self.ttylog_path), [])


class ProxyTTYLogCloseTests(unittest.TestCase):
    """At channel close a proxy stores its TTY log under the hash of its
    input and reports it, as the emulated shell does."""

    def setUp(self) -> None:
        self.ttylog_path = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.ttylog_path)
        patcher = mock.patch.dict(
            os.environ, {"COWRIE_HONEYPOT_TTYLOG_PATH": self.ttylog_path}
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.ssh = MagicMock()
        self.ssh.server.transportId = "t1"

    def channels(self) -> list[Any]:
        return [
            Term("uuid", b"session", self.ssh, 1),
            ExecTerm("uuid", b"session", self.ssh, 1, b"id"),
        ]

    def test_log_is_stored_by_hash_and_reported(self) -> None:
        for channel in self.channels():
            with self.subTest(channel=type(channel).__name__):
                self.ssh.server.events.reset_mock()
                channel.parse_packet("[CLIENT]", b"out")
                channel.channel_closed()
                call = self.ssh.server.events.dispatch.call_args
                self.assertEqual(call.args[0], "cowrie.log.closed")
                fields = call.kwargs
                self.assertEqual(
                    fields["ttylog"],
                    os.path.join(self.ttylog_path, fields["shasum"]),
                )
                self.assertTrue(os.path.exists(fields["ttylog"]))

    def test_close_failure_is_logged_and_not_raised(self) -> None:
        for channel in self.channels():
            with (
                self.subTest(channel=type(channel).__name__),
                mock.patch.object(
                    ttylog, "ttylog_inputhash", side_effect=OSError("disk full")
                ),
                capturedLogs() as events,
            ):
                channel.channel_closed()
                self.assertTrue(
                    any("Failed to close TTY log" in formatEvent(e) for e in events)
                )


class LimitedRecorderTests(unittest.TestCase):
    def setUp(self) -> None:
        directory = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, directory)
        self.logfile = os.path.join(directory, "session.log")
        self.recorder = ttylog.LimitedRecorder(self.logfile, directory)
        self.recorder.start(0.0)
        self.recorder.sizeLimit = 100
        self.recorder.minFree = 0

    def test_writes_within_the_limit_are_recorded(self) -> None:
        self.assertEqual(self.recorder.write(ttylog.TYPE_OUTPUT, b"a" * 100), 100)
        self.assertTrue(self.recorder.recording)

    def test_recording_stops_past_the_limit(self) -> None:
        self.recorder.write(ttylog.TYPE_OUTPUT, b"a" * 60)
        self.assertEqual(self.recorder.write(ttylog.TYPE_OUTPUT, b"b" * 60), 0)
        self.assertEqual(self.recorder.write(ttylog.TYPE_OUTPUT, b"c"), 0)
        self.assertFalse(self.recorder.recording)

    def test_recording_stops_below_min_free(self) -> None:
        self.recorder.sizeLimit = 0
        self.recorder.minFree = 1000
        usage = MagicMock(free=999)
        with mock.patch("shutil.disk_usage", return_value=usage):
            self.assertEqual(
                self.recorder.write(
                    ttylog.TYPE_OUTPUT, b"a" * ttylog.FREE_SPACE_CHECK_INTERVAL
                ),
                0,
            )
        self.assertFalse(self.recorder.recording)

    def test_start_recreates_missing_directory_with_min_free(self) -> None:
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base)
        missing_dir = os.path.join(base, "tty", "day")
        logfile = os.path.join(missing_dir, "session.log")
        recorder = ttylog.LimitedRecorder(logfile, missing_dir)
        recorder.minFree = 1

        self.assertTrue(recorder.start(0.0))
        self.assertTrue(os.path.isfile(logfile))

    def test_start_skips_missing_directory_when_space_is_short(self) -> None:
        base = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, base)
        missing_dir = os.path.join(base, "tty", "day")
        logfile = os.path.join(missing_dir, "session.log")
        recorder = ttylog.LimitedRecorder(logfile, missing_dir)
        recorder.minFree = 1000

        with mock.patch("shutil.disk_usage", return_value=MagicMock(free=999)):
            self.assertFalse(recorder.start(0.0))
        self.assertFalse(os.path.exists(missing_dir))


if __name__ == "__main__":
    unittest.main()
