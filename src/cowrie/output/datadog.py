# SPDX-FileCopyrightText: 2022 udgover <frederic.baguelin@gmail.com>
# SPDX-FileCopyrightText: 2022-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Simple Datadog HTTP logger.
"""

from __future__ import annotations

import json
import platform
from io import BytesIO

from twisted.internet import reactor
from twisted.logger import Logger
from twisted.web import client, http_headers
from twisted.web.client import FileBodyProducer

import cowrie.core.output
from cowrie.core.config import CowrieConfig


class Output(cowrie.core.output.Output):
    _log = Logger()

    def start(self) -> None:
        self.url = CowrieConfig.get("output_datadog", "url").encode("utf8")
        self.api_key = CowrieConfig.get(
            "output_datadog", "api_key", fallback=""
        ).encode("utf8")
        if len(self.api_key) == 0:
            self._log.info("Datadog output module: API key is not defined.")
        self.ddsource = CowrieConfig.get(
            "output_datadog", "ddsource", fallback="cowrie"
        )
        self.ddtags = CowrieConfig.get("output_datadog", "ddtags", fallback="env:dev")
        self.service = CowrieConfig.get(
            "output_datadog", "service", fallback="honeypot"
        )
        self.hostname = CowrieConfig.get(
            "output_datadog", "hostname", fallback=platform.node()
        )
        self.agent = client.Agent(reactor)

    def stop(self) -> None:
        pass

    def write(self, event):
        message = [
            {
                "ddsource": self.ddsource,
                "ddtags": self.ddtags,
                "hostname": self.hostname,
                "message": json.dumps(event),
                "service": self.service,
            }
        ]
        self.postentry(message)

    def postentry(self, entry):
        base_headers = {
            b"Accept": [b"application/json"],
            b"Content-Type": [b"application/json"],
            b"DD-API-KEY": [self.api_key],
        }
        headers = http_headers.Headers(base_headers)
        body = FileBodyProducer(BytesIO(json.dumps(entry).encode("utf8")))

        def send():
            d = self.agent.request(b"POST", self.url, headers, body)
            # The send is done once the response body is in; the connection
            # closes then.
            d.addCallback(client.readBody)
            d.addErrback(self._request_failed)
            return d

        self.send_limited(send)

    def _request_failed(self, failure):
        # Best-effort telemetry: log a failed request (timeout, DNS, reset,
        # ...) rather than leave it as an unhandled Deferred error.
        self._log.info(
            "Datadog request failed: {error}", error=failure.getErrorMessage()
        )
