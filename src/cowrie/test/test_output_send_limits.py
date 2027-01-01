# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Output plugins that send each event to a remote service keep a
# ABOUTME: bounded number of sends in progress and waiting.

from __future__ import annotations

import os
import sys
import tempfile
import types
import unittest
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any, cast
from unittest.mock import Mock, patch

from twisted.internet import defer, task
from twisted.logger import ILogObserver, Logger

if TYPE_CHECKING:
    from collections.abc import Iterator

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"
os.environ.setdefault("COWRIE_OUTPUT_DISCORD_URL", "https://example.invalid/hook")

from cowrie.core import sendlimit
from cowrie.core.sendlimit import MAX_ACTIVE, MAX_QUEUED, SEND_TIMEOUT, SendLimit

try:
    import slack_sdk  # noqa: F401
except ImportError:
    # The slack sdk is an optional dependency; stub it so the plugin imports.
    _slack = types.ModuleType("slack_sdk")
    _slack.WebClient = Mock  # type: ignore[attr-defined]
    sys.modules["slack_sdk"] = _slack

from cowrie.output import datadog, discord, graylog, signal, slack, splunk, telegram


@contextmanager
def capture_log() -> Iterator[list[dict[str, Any]]]:
    """The events the send limit logs while the block runs."""
    events: list[dict[str, Any]] = []
    observer = cast("ILogObserver", events.append)
    with patch.object(sendlimit, "_log", Logger(observer=observer)):
        yield events


# More events than the limits hold, as one shell line produces them.
BURST = MAX_ACTIVE + MAX_QUEUED + 500


def _pending() -> defer.Deferred[Any]:
    """A request the service has not answered yet."""
    return defer.Deferred()


def _make(module: Any) -> Any:
    with patch.object(module.Output, "start", lambda self: None):
        return module.Output()


def _event(n: int) -> dict[str, Any]:
    return {
        "eventid": "cowrie.command.input",
        "input": f"cmd{n}",
        "sensor": "unitTest",
        "src_ip": "192.0.2.1",
        "session": "s1",
    }


class OwnClockTestCase(unittest.TestCase):
    def setUp(self) -> None:
        # Many sends here never finish. Their timeouts go on a clock of the
        # test's own, not on the reactor a later test may run.
        clock = patch.object(sendlimit, "reactor", task.Clock())
        clock.start()
        self.addCleanup(clock.stop)


class SendLimitTests(OwnClockTestCase):
    def test_sends_past_the_limits_are_dropped(self) -> None:
        limit = SendLimit("test")
        started: list[defer.Deferred[Any]] = []

        def send() -> defer.Deferred[Any]:
            started.append(_pending())
            return started[-1]

        for _ in range(BURST):
            limit.submit(send)
        self.assertEqual(len(started), MAX_ACTIVE)
        self.assertEqual(len(limit.queue), MAX_QUEUED)
        self.assertEqual(limit.dropped, BURST - MAX_ACTIVE - MAX_QUEUED)

        started[0].callback(None)
        self.assertEqual(len(started), MAX_ACTIVE + 1)

    def test_sends_that_finish_at_once_all_run(self) -> None:
        limit = SendLimit("test", max_queued=100000)
        ran: list[int] = []
        for i in range(20000):
            limit.submit(lambda i=i: ran.append(i))  # type: ignore[misc]
        self.assertEqual(ran, list(range(20000)))
        self.assertEqual(limit.active, 0)

    def test_failed_send_frees_its_place(self) -> None:
        limit = SendLimit("test", max_active=1)
        first = _pending()
        limit.submit(lambda: first)
        second = Mock(return_value=_pending())
        limit.submit(second)
        second.assert_not_called()
        first.errback(RuntimeError("refused"))
        second.assert_called_once()

    def test_send_that_never_finishes_is_cancelled(self) -> None:
        """A service that accepts the connection and then goes silent must
        not hold a place for good; with all places held, every later event
        would wait and then be dropped."""
        clock = task.Clock()
        limit = SendLimit("test", max_active=1, clock=clock)
        cancelled: list[defer.Deferred[Any]] = []
        limit.submit(lambda: defer.Deferred(cancelled.append))
        second = Mock(return_value=_pending())
        limit.submit(second)
        with capture_log() as events:
            clock.advance(SEND_TIMEOUT)
        self.assertEqual(len(cancelled), 1)
        second.assert_called_once()
        self.assertEqual(
            [e["log_format"] for e in events],
            ["Output {name}: a send took longer than {timeout} seconds; cancelled"],
        )

    def test_send_that_finishes_in_time_is_not_cancelled(self) -> None:
        clock = task.Clock()
        limit = SendLimit("test", clock=clock)
        request: defer.Deferred[Any] = defer.Deferred(lambda d: self.fail("cancelled"))
        limit.submit(lambda: request)
        clock.advance(SEND_TIMEOUT - 1)
        request.callback(None)
        clock.advance(SEND_TIMEOUT)
        self.assertEqual(limit.active, 0)

    def test_failure_a_send_does_not_handle_is_logged(self) -> None:
        limit = SendLimit("test")
        with capture_log() as events:
            limit.submit(lambda: defer.fail(RuntimeError("refused")))
        self.assertEqual(
            [e["log_format"] for e in events],
            ["Output {name}: send failed: {error}"],
        )
        self.assertEqual(events[0]["error"], "refused")
        self.assertEqual(limit.active, 0)


class PluginLimitTests(OwnClockTestCase):
    def _agent_plugin(self, module: Any, **attrs: Any) -> tuple[Any, Mock]:
        out = _make(module)
        out.agent = Mock()
        out.agent.request.side_effect = lambda *a, **k: _pending()
        out.url = b"https://example.invalid"
        for key, value in attrs.items():
            setattr(out, key, value)
        return out, out.agent.request

    def test_datadog(self) -> None:
        out, request = self._agent_plugin(
            datadog,
            ddsource="cowrie",
            ddtags="env:test",
            service="honeypot",
            hostname="unitTest",
            api_key=b"",
        )
        for i in range(BURST):
            out.write(_event(i))
        self.assertEqual(request.call_count, MAX_ACTIVE)

    def test_graylog(self) -> None:
        out, request = self._agent_plugin(graylog)
        for i in range(BURST):
            out.write(_event(i))
        self.assertEqual(request.call_count, MAX_ACTIVE)

    def test_splunk(self) -> None:
        out, request = self._agent_plugin(
            splunk,
            token="t",
            index="main",
            source="cowrie",
            sourcetype="cowrie",
            host=None,
        )
        for i in range(BURST):
            out.write(_event(i))
        self.assertEqual(request.call_count, MAX_ACTIVE)

    def test_signal(self) -> None:
        out = _make(signal)
        out.api_url = "https://example.invalid"
        out.sender = "+1"
        out.recipients = ["+2"]
        with patch("treq.post", side_effect=lambda *a, **k: _pending()) as post:
            for i in range(BURST):
                out.write(_event(i))
        self.assertEqual(post.call_count, MAX_ACTIVE)

    def test_telegram(self) -> None:
        out = _make(telegram)
        out.bot_token = "token"
        out.chat_id = "123"
        with patch("treq.get", side_effect=lambda *a, **k: _pending()) as get:
            for i in range(BURST):
                out.write(_event(i))
        self.assertEqual(get.call_count, MAX_ACTIVE)

    def test_telegram_reads_the_response(self) -> None:
        """treq keeps a connection whose response was not read open."""
        out = _make(telegram)
        out.bot_token = "token"
        out.chat_id = "123"
        response = object()
        with (
            patch("treq.get", return_value=defer.succeed(response)),
            patch("treq.content", return_value=defer.succeed(b"{}")) as content,
        ):
            out.write(_event(0))
        content.assert_called_once_with(response)

    def test_signal_reads_the_response(self) -> None:
        out = _make(signal)
        out.api_url = "https://example.invalid"
        out.sender = "+1"
        out.recipients = ["+2"]
        response = object()
        with (
            patch("treq.post", return_value=defer.succeed(response)),
            patch("treq.content", return_value=defer.succeed(b"{}")) as content,
        ):
            out.write({**_event(0), "eventid": "cowrie.command.failed"})
        content.assert_called_once_with(response)

    def test_splunk_reads_a_successful_response(self) -> None:
        """A connection whose response body was not read stays open, and the
        send would count as done while it does."""
        out, request = self._agent_plugin(
            splunk,
            token="t",
            index="main",
            source="cowrie",
            sourcetype="cowrie",
            host=None,
        )
        response = Mock(code=200)
        request.side_effect = None
        request.return_value = defer.succeed(response)
        with patch(
            "twisted.web.client.readBody", return_value=defer.succeed(b"{}")
        ) as read_body:
            out.write(_event(0))
        read_body.assert_called_once_with(response)

    def test_slack_posts_outside_the_reactor_thread(self) -> None:
        out = _make(slack)
        out.sc = Mock()
        out.slack_channel = "#c"
        out.simplified = True
        out.show_timestamp = False
        out.verbose = True
        with patch(
            "twisted.internet.threads.deferToThread",
            side_effect=lambda *a, **k: _pending(),
        ) as in_thread:
            for i in range(BURST):
                out.write(_event(i))
        out.sc.chat_postMessage.assert_not_called()
        self.assertEqual(in_thread.call_count, 1)
        self.assertIs(in_thread.call_args.args[0], out.sc.chat_postMessage)

    def test_slack_posts_one_at_a_time(self) -> None:
        """Each post holds a thread of the reactor's pool, which DNS lookups
        and other plugins share, and Slack limits how fast one may post."""
        out = _make(slack)
        out.sc = Mock()
        out.slack_channel = "#c"
        out.simplified = True
        out.show_timestamp = False
        out.verbose = True
        with patch(
            "twisted.internet.threads.deferToThread",
            side_effect=lambda *a, **k: _pending(),
        ) as in_thread:
            for i in range(3):
                out.write(_event(i))
        self.assertEqual(in_thread.call_count, 1)

    def test_discord_queue(self) -> None:
        out = discord.Output()
        out.agent = Mock()
        out.agent.request.side_effect = lambda *a, **k: _pending()
        for i in range(BURST):
            out.write(_event(i))
        self.assertEqual(out.agent.request.call_count, 1)
        self.assertEqual(len(out._queue), MAX_QUEUED)


if __name__ == "__main__":
    unittest.main()
