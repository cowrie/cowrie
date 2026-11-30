# SPDX-FileCopyrightText: 2015 Adam Ringwood <adam@nexadmin.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Send SSH logins to SANS DShield.
See https://isc.sans.edu/ssh.html
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
from typing import Any

import treq
from twisted.internet import defer, error
from twisted.logger import Logger

import cowrie.core.output
from cowrie.core.config import CowrieConfig

HTTP_TIMEOUT = 10
VERSION = 20260506

SUBMIT_URL = b"https://www.dshield.org/submitapi/"
DEBUG_SUBMIT_URL = b"https://www.dshield.org/devsubmitapi/"


class Output(cowrie.core.output.Output):
    """
    dshield output
    """

    _log = Logger()

    debug: bool = False
    userid: str
    batch_size: int
    batch: list[Any]
    session_state: dict[str, dict[str, str]]

    def start(self):
        self.auth_key = CowrieConfig.get("output_dshield", "auth_key")
        self.userid = CowrieConfig.get("output_dshield", "userid")
        self.batch_size = CowrieConfig.getint("output_dshield", "batch_size")
        self.debug = CowrieConfig.getboolean("output_dshield", "debug", fallback=False)
        self.batch = []  # This is used to store login attempts in batches
        # Per-session enrichment fields (lastcommand, hassh, banner). Keyed on
        # session id so concurrent sessions do not stomp each other's state.
        self.session_state = {}

        self._warn_if_legacy_auth_key()

    def _warn_if_legacy_auth_key(self) -> None:
        """
        The pre-2026 DShield API took a base64-encoded auth_key and decoded
        it before computing the HMAC. The current submitapi uses the key as
        a raw string. Warn loudly if the configured key still looks
        base64-encoded so an operator notices before submissions are
        silently rejected.
        """
        try:
            base64.b64decode(self.auth_key, validate=True)
        except (binascii.Error, ValueError):
            return
        if "=" in self.auth_key:
            self._log.warn(
                "dshield: auth_key looks base64-encoded but the current "
                "DShield submit API expects the raw key. Update your "
                "config if submissions are rejected."
            )

    def stop(self):
        pass

    def _state(self, session: str) -> dict[str, str]:
        state = self.session_state.get(session)
        if state is None:
            state = {
                "lastcommand": "",
                "hassh": "",
                "banner": "",
                "username": "",
                "password": "",
                "src_ip": "",
                "timestamp": "",
            }
            self.session_state[session] = state
        return state

    def write(self, event):
        eventid = event["eventid"]
        session = event.get("session", "")
        state = self._state(session)
        if eventid == "cowrie.session.closed":
            self.batch.append(
                {
                    "timestamp": event["time"],
                    "source_ip": event["src_ip"],
                    "user": state["username"],
                    "password": state["password"],
                    "lastcommand": state["lastcommand"],
                    "hassh": state["hassh"],
                    "banner": state["banner"],
                }
            )
            # The state has been consumed into the batch entry above and the
            # session is over, so drop it rather than carrying one entry per
            # session ever seen for the life of the process.
            self.session_state.pop(session, None)

            if self.debug:
                self._log.info(
                    "dshield: log appended, batch size {batch_len} max size {batch_size}",
                    batch_len=len(self.batch),
                    batch_size=self.batch_size,
                )

            if len(self.batch) >= self.batch_size:
                if self.debug:
                    self._log.info("dshield: batch size reached, submitting")
                batch_to_send = self.batch
                self.submit_entries(batch_to_send)
                self.batch = []
        elif eventid in ("cowrie.login.success", "cowrie.login.failed"):
            self._log.info("dshield: cowrie.login.success or cowrie.login.failed")
            self._state(session)["username"] = event.get("username", "")
            self._state(session)["password"] = event.get("password", "")
            self._log.info(
                "dshield: {username} {password}",
                username=state["username"],
                password=state["password"],
            )
        elif eventid == "cowrie.direct-tcpip.request":
            self._log.info("dshield: cowrie.direct-tcpip.request")
            self._state(session)["lastcommand"] = event.get("message", "")
        elif eventid == "cowrie.command.input":
            self._log.info("dshield: cowrie.command.input")
            self._state(session)["lastcommand"] = event["input"]
        elif eventid == "cowrie.client.kex":
            self._state(session)["hassh"] = event["hassh"]
        elif eventid == "cowrie.client.version":
            self._state(session)["banner"] = event["version"]

    def transmission_error(self, batch):
        self.batch.extend(batch)
        if len(self.batch) > self.batch_size * 2:
            self.batch = self.batch[-self.batch_size :]

    @defer.inlineCallbacks
    def submit_entries(self, batch):
        """
        DShield logs are sent to the https://www.dshield.org/submitapi/ endpoint.
        For debugging, use https://www.dshield.org/devsubmitapi/.
        """
        url = DEBUG_SUBMIT_URL if self.debug else SUBMIT_URL
        if self.debug:
            self._log.info("dshield: using debug url {url!r}", url=url)

        # Build authentication header
        nonce = base64.b64encode(os.urandom(8)).decode("ascii")
        digest = hmac.new(
            (nonce + str(self.userid)).encode("utf-8"),
            msg=self.auth_key.encode("utf-8"),
            digestmod=hashlib.sha256,
        ).digest()
        hash64 = base64.b64encode(digest).decode("ascii")
        auth_header = (
            f"ISC-HMAC-SHA256 Credentials={hash64} Userid={self.userid} Nonce={nonce}"
        )
        if self.debug:
            self._log.info(
                "dshield: authentication header {auth_header}", auth_header=auth_header
            )

        payload = {
            "type": "cowrie",
            "logs": batch,
            "authheader": auth_header,
        }

        headers: dict[bytes | str, list[bytes | str]] = {
            b"Content-Type": [b"application/json"],
            b"User-Agent": [f"Cowrie-{VERSION}".encode("ascii")],
            b"X-ISC-Authorization": [auth_header.encode("ascii")],
            b"X-ISC-LogType": [b"cowrie"],
        }

        if self.debug:
            self._log.info("dshield: posting headers {headers!r}", headers=headers)
            self._log.info("dshield: posting payload {payload!r}", payload=payload)

        try:
            response = yield treq.post(
                url=url,
                headers=headers,
                data=json.dumps(payload).encode("utf-8"),
                timeout=HTTP_TIMEOUT,
                allow_redirects=False,
            )
            body = yield response.text()
        except (
            defer.CancelledError,
            error.ConnectingCancelledError,
            error.DNSLookupError,
        ) as e:
            self._log.info("dshield: request failed: {error}", error=e)
            self.transmission_error(batch)
            return
        except Exception as e:
            self._log.info("dshield: request failed: {error}", error=e)
            self.transmission_error(batch)
            return

        if self.debug:
            self._log.info("dshield: status code {code}", code=response.code)
            self._log.info("dshield: response {body}", body=body)

        if 200 <= response.code < 300:
            self._log.info("dshield: submit response {body}", body=body)
        else:
            self._log.error(
                "dshield: ERROR status {code}: {body}", code=response.code, body=body
            )
            self.transmission_error(batch)
