# SPDX-FileCopyrightText: 2026 Uman Shahzad <uman@mslm.io>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Look up the attacker's IP address with VPNDetection, to tell whether the
connection came through a VPN, Tor or a privacy relay.
"""

from __future__ import annotations

import ipaddress
import json
import time
from collections import OrderedDict
from typing import Any

import treq
from twisted.internet import defer, error
from twisted.logger import Logger
from twisted.web.client import RequestTransmissionFailed, ResponseFailed

import cowrie.core.output
from cowrie.core.config import CowrieConfig

API_URL = "https://api.vpndetection.io/"
USER_AGENT = "cowrie-vpndetection"
HTTP_TIMEOUT = 10

# Attackers reconnect a lot, so an answer is kept for a day.
CACHE_SECONDS = 24 * 60 * 60
CACHE_SIZE = 10000
# No lookups for this long after the API refuses the key or the quota is spent.
PAUSE_SECONDS = 60 * 60

FLAGS = {
    "is_vpn": "a VPN",
    "is_tor": "Tor",
    "is_relay": "a privacy relay",
}


def is_public(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_global
    except ValueError:
        return False


class Output(cowrie.core.output.Output):
    """
    vpndetection output
    """

    _log = Logger()

    def start(self) -> None:
        """
        Start output plugin
        """
        self.api_key: str | None = CowrieConfig.get(
            "output_vpndetection", "api_key", fallback=None
        )
        self._cache: OrderedDict[str, tuple[float, dict[str, bool]]] = OrderedDict()
        # Sessions waiting for a lookup of their address that is under way.
        self._waiting: dict[str, list[dict[str, Any]]] = {}
        self._paused_until: float = 0.0

    def stop(self) -> None:
        """
        Stop output plugin
        """
        pass

    def write(self, event: dict[str, Any]) -> None:
        if event["eventid"] == "cowrie.session.connect" and is_public(event["src_ip"]):
            self.send_limited(lambda: self.check(event))

    @defer.inlineCallbacks
    def check(self, event):
        """
        Report on the session's address, from the cache or with one lookup
        """
        src_ip = event["src_ip"]
        flags = self._cached(src_ip)
        if flags is not None:
            self._report(event, flags)
            return
        if src_ip in self._waiting:
            self._waiting[src_ip].append(event)
            return
        if time.monotonic() < self._paused_until:
            return

        self._waiting[src_ip] = [event]
        try:
            flags = yield self.lookup(src_ip)
        finally:
            sessions = self._waiting.pop(src_ip)
        if flags is None:
            return
        self._cache[src_ip] = (time.monotonic() + CACHE_SECONDS, flags)
        if len(self._cache) > CACHE_SIZE:
            self._cache.popitem(last=False)
        for session in sessions:
            self._report(session, flags)

    @defer.inlineCallbacks
    def lookup(self, src_ip):
        """
        Ask the API about an address. Returns the flags it answered, or None
        """
        headers: dict[bytes | str, list[bytes | str]] = {"User-Agent": [USER_AGENT]}
        if self.api_key:
            headers["X-Api-Key"] = [self.api_key]

        try:
            response = yield treq.get(
                f"{API_URL}{src_ip}",
                headers=headers,
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
            try:
                body = yield response.text()
            except (UnicodeDecodeError, LookupError):
                # The status still tells us when to pause lookups.
                body = "{}"
        except (
            defer.CancelledError,
            error.ConnectError,
            error.ConnectingCancelledError,
            error.DNSLookupError,
            RequestTransmissionFailed,
            ResponseFailed,
        ):
            self._log.info("VPNDetection request failed (timeout or connection error)")
            return None

        try:
            answer = json.loads(body)
        except ValueError:
            answer = None
        if not isinstance(answer, dict):
            answer = {}

        if response.code != 200:
            self._log.error(
                "VPNDetection: got error {code}: {message}",
                code=response.code,
                message=answer.get("error", ""),
            )
            if response.code in (401, 403, 429):
                self._paused_until = time.monotonic() + PAUSE_SECONDS
            return None

        flags = {
            flag: answer[flag] for flag in FLAGS if isinstance(answer.get(flag), bool)
        }
        if not flags:
            self._log.error("VPNDetection: got an answer without any flags")
            return None
        return flags

    def _cached(self, src_ip: str) -> dict[str, bool] | None:
        if src_ip not in self._cache:
            return None
        expires, flags = self._cache[src_ip]
        if time.monotonic() >= expires:
            del self._cache[src_ip]
            return None
        return flags

    def _report(self, event: dict[str, Any], flags: dict[str, bool]) -> None:
        found = [name for flag, name in FLAGS.items() if flags.get(flag)]
        if found:
            verdict = f"is {' and '.join(found)}"
        else:
            *rest, last = (FLAGS[flag] for flag in flags)
            verdict = (
                f"is not {', '.join(rest)} or {last}" if rest else f"is not {last}"
            )
        # An answer can leave the VPN flag out: unknown, which is not a no.
        if "is_vpn" not in flags:
            verdict += ", VPN unknown"
        self.dispatch(
            eventid="cowrie.vpndetection.result",
            session=event["session"],
            src_ip=event["src_ip"],
            protocol=event["protocol"],
            format=f"VPNDetection: %(src_ip)s {verdict}",
            **flags,
        )
