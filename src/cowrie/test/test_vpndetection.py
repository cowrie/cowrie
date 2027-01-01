# SPDX-FileCopyrightText: 2026 Uman Shahzad <uman@mslm.io>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the VPNDetection output plugin: what it reports, one lookup
# ABOUTME: per address, a missing VPN flag, and failed or refused lookups.

from __future__ import annotations

import json
import os
import tempfile
import unittest
from typing import Any
from unittest.mock import Mock, patch

from twisted.internet import defer, error
from twisted.python.failure import Failure
from twisted.web.client import ResponseNeverReceived

from cowrie.output.vpndetection import CACHE_SECONDS, PAUSE_SECONDS, Output

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

# The start of a real answer for a VPN's address, with the address changed.
VPN = {
    "ip": "1.2.3.4",
    "is_bogon": False,
    "is_vpn": True,
    "is_relay": False,
    "is_tor": False,
    "is_anycast": False,
    "relay": {},
    "tor": {},
}
CLEAN = {**VPN, "is_vpn": False}
TOR = {**CLEAN, "is_tor": True}


def response(answer: Any, code: int = 200) -> Mock:
    result = Mock()
    result.code = code
    body = answer if isinstance(answer, str) else json.dumps(answer)
    result.text.side_effect = lambda: defer.succeed(body)
    return result


def connect(src_ip: str = "1.2.3.4", session: str = "s1") -> dict[str, Any]:
    return {
        "eventid": "cowrie.session.connect",
        "session": session,
        "src_ip": src_ip,
        "protocol": "ssh",
    }


class VPNDetectionTests(unittest.TestCase):
    def setUp(self) -> None:
        self.output = Output()
        self.dispatch = Mock()
        self.output.dispatch = self.dispatch  # type: ignore[method-assign]
        get = patch("cowrie.output.vpndetection.treq.get")
        self.get = get.start()
        self.addCleanup(get.stop)
        clock = patch("cowrie.output.vpndetection.time.monotonic", return_value=1000.0)
        self.clock = clock.start()
        self.addCleanup(clock.stop)

    def answer(self, answer: Any, code: int = 200) -> None:
        self.get.side_effect = lambda *args, **kwargs: defer.succeed(
            response(answer, code)
        )

    def results(self) -> list[dict[str, Any]]:
        return [dict(call.kwargs) for call in self.dispatch.call_args_list]

    def test_vpn_is_reported(self) -> None:
        self.answer(VPN)
        self.output.write(connect())
        self.assertEqual(
            self.results(),
            [
                {
                    "eventid": "cowrie.vpndetection.result",
                    "session": "s1",
                    "src_ip": "1.2.3.4",
                    "protocol": "ssh",
                    "format": "VPNDetection: %(src_ip)s is a VPN",
                    "is_vpn": True,
                    "is_tor": False,
                    "is_relay": False,
                }
            ],
        )

    def test_verdicts(self) -> None:
        for answer, verdict in (
            (TOR, "is Tor"),
            ({**TOR, "is_vpn": True}, "is a VPN and Tor"),
            (CLEAN, "is not a VPN, Tor or a privacy relay"),
        ):
            with self.subTest(verdict=verdict):
                self.output.start()
                self.dispatch.reset_mock()
                self.answer(answer)
                self.output.write(connect())
                self.assertEqual(
                    self.results()[0]["format"], f"VPNDetection: %(src_ip)s {verdict}"
                )

    def test_missing_vpn_flag_is_unknown(self) -> None:
        self.answer({k: v for k, v in CLEAN.items() if k != "is_vpn"})
        self.output.write(connect())
        (result,) = self.results()
        self.assertNotIn("is_vpn", result)
        self.assertEqual(
            result["format"],
            "VPNDetection: %(src_ip)s is not Tor or a privacy relay, VPN unknown",
        )

    def test_key_is_optional(self) -> None:
        self.answer(CLEAN)
        self.output.write(connect("1.2.3.4"))
        self.output.api_key = "test-key"
        self.output.write(connect("1.2.3.5"))
        without, with_key = (call.kwargs["headers"] for call in self.get.call_args_list)
        self.assertNotIn("X-Api-Key", without)
        self.assertEqual(with_key["X-Api-Key"], ["test-key"])

    def test_only_connections_from_public_addresses_are_looked_up(self) -> None:
        self.output.write({**connect(), "eventid": "cowrie.login.failed"})
        for src_ip in ("192.168.1.2", "127.0.0.1", "::1", "not an address"):
            self.output.write(connect(src_ip))
        self.get.assert_not_called()

    def test_address_is_looked_up_once_a_day(self) -> None:
        self.answer(VPN)
        self.output.write(connect(session="s1"))
        self.output.write(connect(session="s2"))
        self.assertEqual(self.get.call_count, 1)
        self.assertEqual([r["session"] for r in self.results()], ["s1", "s2"])
        self.clock.return_value += CACHE_SECONDS
        self.output.write(connect(session="s3"))
        self.assertEqual(self.get.call_count, 2)

    def test_sessions_opened_together_share_a_lookup(self) -> None:
        pending: defer.Deferred[Any] = defer.Deferred()
        self.get.side_effect = lambda *args, **kwargs: pending
        for n in range(20):
            self.output.write(connect(session=f"s{n}"))
        self.assertEqual(self.get.call_count, 1)
        pending.callback(response(VPN))
        self.assertEqual(
            [r["session"] for r in self.results()], [f"s{n}" for n in range(20)]
        )

    def test_failed_request_is_handled_and_tried_again(self) -> None:
        for failure in (
            ResponseNeverReceived([Failure(defer.CancelledError())]),
            defer.CancelledError(),
            error.DNSLookupError(),
            error.ConnectionRefusedError(),
        ):
            with self.subTest(failure=failure):
                self.get.side_effect = lambda *args, f=failure, **kwargs: defer.fail(f)
                d = self.output.check(connect())
                results: list[Any] = []
                d.addBoth(results.append)
                self.assertEqual(results, [None])
                self.assertEqual(self.results(), [])
        self.answer(VPN)
        self.output.write(connect())
        self.assertEqual(len(self.results()), 1)

    def test_refused_key_or_spent_quota_pauses_lookups(self) -> None:
        for code in (401, 429):
            with self.subTest(code=code):
                self.output.start()
                self.get.reset_mock()
                self.answer({"error": "refused"}, code)
                self.output.write(connect("1.2.3.4"))
                self.output.write(connect("1.2.3.5"))
                self.assertEqual(self.get.call_count, 1)
                self.clock.return_value += PAUSE_SECONDS
                self.output.write(connect("1.2.3.5"))
                self.assertEqual(self.get.call_count, 2)
        self.assertEqual(self.results(), [])

    def test_bad_encoding_does_not_cache_a_result(self) -> None:
        for failure in (
            UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
            LookupError("unknown encoding"),
        ):
            with self.subTest(failure=failure):
                reply = response("")
                reply.text.side_effect = lambda f=failure: defer.fail(f)
                self.get.return_value = defer.succeed(reply)
                results: list[Any] = []
                self.output.check(connect()).addBoth(results.append)
                self.assertEqual(results, [None])
                self.assertEqual(self.results(), [])
        self.answer(VPN)
        self.output.write(connect())
        self.assertEqual(len(self.results()), 1)

    def test_unreadable_rate_limit_still_pauses_lookups(self) -> None:
        reply = response("", 429)
        reply.text.side_effect = lambda: defer.fail(LookupError("unknown encoding"))
        self.get.return_value = defer.succeed(reply)
        self.output.write(connect())
        self.output.write(connect("1.2.3.5"))
        self.assertEqual(self.get.call_count, 1)
        self.assertEqual(self.results(), [])

    def test_unreadable_answer_is_not_reported(self) -> None:
        for answer in ("<html>", "[]", "{}", {"is_vpn": "yes"}):
            with self.subTest(answer=answer):
                self.answer(answer)
                self.output.write(connect())
                self.assertEqual(self.results(), [])
        self.answer("<html>", 502)
        self.output.write(connect())
        self.assertEqual(self.results(), [])


if __name__ == "__main__":
    unittest.main()
