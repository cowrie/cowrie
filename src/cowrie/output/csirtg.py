# SPDX-FileCopyrightText: 2016 Wes <wes@barely3am.com>
# SPDX-FileCopyrightText: 2016-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import json
from datetime import datetime
from typing import Any
from urllib.parse import quote

import treq
from twisted.internet import defer, error
from twisted.logger import Logger
from twisted.web.client import ResponseFailed

import cowrie.core.output
from cowrie.core.config import CowrieConfig

API_BASE = "https://csirtg.io/api"
HTTP_TIMEOUT = 15
COWRIE_USER_AGENT = "Cowrie Honeypot"

# The port and tags reported for each transport a session event names.
TRANSPORTS = {"ssh": (22, "scanner,ssh"), "telnet": (23, "scanner,telnet")}

REQUEST_FAILURES = (
    defer.CancelledError,
    error.ConnectingCancelledError,
    error.DNSLookupError,
    ResponseFailed,
)


class Output(cowrie.core.output.Output):
    """
    CSIRTG output
    """

    _log = Logger()

    token: str
    user: str
    feed: str
    debug: bool
    description: str
    context: dict[str, set[str]]

    def start(self) -> None:
        token = CowrieConfig.get("output_csirtg", "token", fallback="a1b2c3d4")
        if token == "a1b2c3d4":
            self._log.info("output_csirtg: token not found in configuration file")
            # An ordinary error lets load_plugins log and skip this plugin.
            raise ValueError
        self.token = token
        self.user = CowrieConfig.get("output_csirtg", "username")
        self.feed = CowrieConfig.get("output_csirtg", "feed")
        self.debug = CowrieConfig.getboolean("output_csirtg", "debug", fallback=False)
        self.description = CowrieConfig.get("output_csirtg", "description")
        self.context = {}

    def stop(self) -> None:
        pass

    def write(self, event: dict[str, Any]) -> None:
        """
        Only pass on connection events
        """
        if event["eventid"] == "cowrie.session.connect":
            self.submitIp(event)

    def _endpoint(self) -> bytes:
        user = quote(self.user, safe="")
        feed = quote(self.feed, safe="")
        return f"{API_BASE}/users/{user}/feeds/{feed}/indicators".encode("ascii")

    def _headers(self) -> dict[bytes | str, list[bytes | str]]:
        return {
            b"Accept": [b"application/json"],
            b"Content-Type": [b"application/json"],
            b"Authorization": [f"Token token={self.token}".encode()],
            b"User-Agent": [COWRIE_USER_AGENT.encode("ascii")],
        }

    def submitIp(self, e: dict[str, Any]) -> None:
        peerIP = e["src_ip"]
        ts = e["timestamp"]
        protocol = e.get("protocol")

        if protocol not in TRANSPORTS:
            return

        today = str(datetime.now().date())

        if not self.context.get(today):
            self.context = {today: set()}

        key = ",".join([peerIP, protocol])

        if key in self.context[today]:
            return

        self.context[today].add(key)

        port, tags = TRANSPORTS[protocol]

        indicator = {
            "user": self.user,
            "feed": self.feed,
            "indicator": peerIP,
            "portlist": port,
            "protocol": "tcp",
            "tags": tags,
            "firsttime": ts,
            "lasttime": ts,
            "description": self.description,
        }

        if self.debug:
            self._log.info(
                "output_csirtg: Submitting {indicator!r} to CSIRTG",
                indicator=indicator,
            )

        self._post_indicator(indicator)

    @defer.inlineCallbacks
    def _post_indicator(self, indicator: dict[str, Any]) -> Any:
        body = json.dumps({"indicator": indicator}).encode("utf-8")
        try:
            response = yield treq.post(
                url=self._endpoint(),
                headers=self._headers(),
                data=body,
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
            response_text = yield response.text()
        except REQUEST_FAILURES as exc:
            self._log.info("output_csirtg: request failed: {error}", error=exc)
            return

        if 200 <= response.code < 300:
            location = ""
            try:
                parsed = json.loads(response_text)
                if isinstance(parsed, dict):
                    location = str(parsed.get("location", ""))
            except ValueError:
                parsed = response_text
            if self.debug:
                self._log.info(
                    "output_csirtg: Submitted {result!r} to CSIRTG", result=parsed
                )
            self._log.info(
                "output_csirtg: submitted to csirtg at {location}",
                location=location,
            )
        else:
            self._log.error(
                "output_csirtg: error status {code}: {body}",
                code=response.code,
                body=response_text,
            )
