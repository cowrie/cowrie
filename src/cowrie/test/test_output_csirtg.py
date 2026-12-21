# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The csirtg output plugin reads its token when it starts, and submits
# ABOUTME: one indicator per source IP and transport a day, keyed on protocol.

from __future__ import annotations

import importlib
import json
import os
import sys
import unittest
from typing import TYPE_CHECKING, Any
from unittest.mock import Mock, patch

from twisted.internet import defer
from twisted.web.client import ResponseFailed

from cowrie.test.configoverride import override_option

if TYPE_CHECKING:
    import types

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

SECTION = "output_csirtg"


def _import() -> types.ModuleType:
    sys.modules.pop("cowrie.output.csirtg", None)
    return importlib.import_module("cowrie.output.csirtg")


def _configure(test: unittest.TestCase, token: str) -> None:
    """Give the plugin a complete section."""
    for option, value in {
        "token": token,
        "username": "user",
        "feed": "feed",
        "description": "cowrie",
    }.items():
        override_option(test, SECTION, option, value)


def _connect(src_ip: str, protocol: str | None) -> dict[str, Any]:
    event: dict[str, Any] = {
        "eventid": "cowrie.session.connect",
        "session": "abc123",
        "src_ip": src_ip,
        "src_port": 55555,
        "timestamp": "2026-10-15T10:00:00.000000Z",
    }
    if protocol is not None:
        event["protocol"] = protocol
    return event


def _ok_response(location: str = "https://csirtg.io/api/x/1") -> Mock:
    response = Mock()
    response.code = 201
    response.text.return_value = defer.succeed(json.dumps({"location": location}))
    return response


class CsirtgConfigTests(unittest.TestCase):
    def setUp(self) -> None:
        _configure(self, "a1b2c3d4")

    def test_import_without_token_does_not_exit(self) -> None:
        """Only an enabled plugin needs a token; importing the module must
        not end the process."""
        _import()

    def test_placeholder_token_raises_instead_of_exiting(self) -> None:
        """load_plugins skips a plugin whose start() raises, but a SystemExit
        would end the honeypot; a missing token must be an ordinary error."""
        csirtg = _import()

        with self.assertRaises(ValueError):
            csirtg.Output()

    def test_start_uses_token_set_after_import(self) -> None:
        csirtg = _import()
        override_option(self, SECTION, "token", "token-after-import")

        out = csirtg.Output()

        self.assertEqual(out.token, "token-after-import")


class CsirtgSubmitTests(unittest.TestCase):
    def setUp(self) -> None:
        _configure(self, "test-token")
        self.mod = _import()
        self.out = self.mod.Output()

    def _submit(self, *events: dict[str, Any]) -> list[dict[str, Any]]:
        """Run events through write() and return the indicators submitted."""
        post = Mock(side_effect=lambda **kwargs: defer.succeed(_ok_response()))
        with patch.object(self.mod.treq, "post", post):
            for event in events:
                self.out.write(event)
        return [json.loads(c.kwargs["data"])["indicator"] for c in post.call_args_list]

    def test_request_uses_csirtg_api_endpoint_and_token_header(self) -> None:
        post = Mock(side_effect=lambda **kwargs: defer.succeed(_ok_response()))
        with patch.object(self.mod.treq, "post", post):
            self.out.write(_connect("1.2.3.4", "ssh"))
        post.assert_called_once()
        kwargs = post.call_args.kwargs
        self.assertEqual(
            kwargs["url"], b"https://csirtg.io/api/users/user/feeds/feed/indicators"
        )
        self.assertEqual(
            kwargs["headers"][b"Authorization"], [b"Token token=test-token"]
        )

    def test_ssh_connect_is_submitted_as_an_ssh_scanner(self) -> None:
        submitted = self._submit(_connect("1.2.3.4", "ssh"))
        self.assertEqual(len(submitted), 1)
        self.assertEqual(submitted[0]["indicator"], "1.2.3.4")
        self.assertEqual(submitted[0]["portlist"], 22)
        self.assertEqual(submitted[0]["tags"], "scanner,ssh")

    def test_telnet_connect_is_submitted_as_a_telnet_scanner(self) -> None:
        submitted = self._submit(_connect("1.2.3.4", "telnet"))
        self.assertEqual(len(submitted), 1)
        self.assertEqual(submitted[0]["portlist"], 23)
        self.assertEqual(submitted[0]["tags"], "scanner,telnet")

    def test_same_ip_and_transport_is_submitted_once_a_day(self) -> None:
        submitted = self._submit(
            _connect("1.2.3.4", "ssh"),
            _connect("1.2.3.4", "ssh"),
            _connect("1.2.3.4", "telnet"),
        )
        self.assertEqual([i["portlist"] for i in submitted], [22, 23])

    def test_event_without_a_known_transport_is_ignored(self) -> None:
        self.assertEqual(self._submit(_connect("1.2.3.4", None)), [])

    def test_network_failure_is_logged_not_unhandled(self) -> None:
        post = Mock(side_effect=lambda **kwargs: defer.fail(ResponseFailed([])))
        with patch.object(self.mod.treq, "post", post):
            self.out.write(_connect("1.2.3.4", "ssh"))
        post.assert_called_once()


if __name__ == "__main__":
    unittest.main()
