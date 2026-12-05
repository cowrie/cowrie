# SPDX-FileCopyrightText: 2024 Aryan Shastri <aryanshastri1306@gmail.com>
# SPDX-FileCopyrightText: 2024-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# Output plugin for Signal messenger notifications via signal-cli-rest-api.
# https://github.com/bbernhard/signal-cli-rest-api

from __future__ import annotations

import json
from typing import Any

import treq
from twisted.logger import Logger

import cowrie.core.output
from cowrie.core.config import CowrieConfig


class Output(cowrie.core.output.Output):
    """Signal messenger output plugin."""

    _log = Logger()

    def start(self) -> None:
        self.api_url = CowrieConfig.get("output_signal", "api_url").rstrip("/")
        self.sender = CowrieConfig.get("output_signal", "sender")
        recipients_raw = CowrieConfig.get("output_signal", "recipients")
        self.recipients = [r.strip() for r in recipients_raw.split(",") if r.strip()]

    def stop(self) -> None:
        # Nothing to clean up; treq requests are fire-and-forget
        pass

    def write(self, event: dict[str, Any]) -> None:
        msgtxt = f"[Cowrie {event['sensor']}]\nEvent: {event['eventid']}\nSource: {event['src_ip']}\nSession: {event['session']}"

        if event["eventid"] == "cowrie.login.success":
            msgtxt += f"\nUsername: {event['username']}\nPassword: {event['password']}"
            self._send(msgtxt)
        elif event["eventid"] in ("cowrie.command.failed", "cowrie.command.input"):
            msgtxt += f"\nCommand: {event['input']}"
            self._send(msgtxt)
        elif event["eventid"] == "cowrie.session.file_download":
            msgtxt += f"\nUrl: {event.get('url', '')}"
            self._send(msgtxt)

    def _send(self, message: str) -> None:
        self._log.info("Signal plugin sending notification")
        payload = json.dumps(
            {
                "number": self.sender,
                "recipients": self.recipients,
                "message": message,
            }
        ).encode("utf-8")
        headers: dict[bytes | str, list[bytes | str]] = {
            b"Content-Type": [b"application/json"]
        }

        def send():
            d = treq.post(
                f"{self.api_url}/v2/send",
                data=payload,
                headers=headers,
                allow_redirects=False,
            )
            # Read the response: treq keeps a connection whose body was not
            # read open, outside its pool.
            d.addCallback(treq.content)
            d.addErrback(
                lambda f: self._log.failure("Signal plugin request failed", failure=f)
            )
            return d

        self.send_limited(send)
