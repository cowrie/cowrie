# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The prometheus output plugin labels its metrics with the hostname
# ABOUTME: configured when it starts, not the one configured at import time.

from __future__ import annotations

import os
import sys
import unittest
from typing import Any
from unittest.mock import MagicMock, patch

from cowrie.test.configoverride import override_option

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

try:
    import prometheus_client  # noqa: F401
except ImportError:
    # The client is an optional dependency; stub it so the plugin imports.
    sys.modules["prometheus_client"] = MagicMock()

from cowrie.output import prometheus


class PrometheusHostLabelTests(unittest.TestCase):
    def test_host_label_set_after_import(self) -> None:
        override_option(self, "honeypot", "hostname", "sensor-after-import")

        with patch.object(prometheus, "start_http_server"):
            out = prometheus.Output()
        self.addCleanup(out.stop)

        with patch.object(prometheus, "commands_total") as commands_total:
            out.write({"eventid": "cowrie.command.input", "input": "ls -la"})

        commands_total.labels.assert_called_once_with("ls", "sensor-after-import")


class PrometheusLabelLimitTests(unittest.TestCase):
    """Label values from the client's input are bounded in number and length."""

    COUNT = 3000

    def setUp(self) -> None:
        with patch.object(prometheus, "start_http_server"):
            self.out = prometheus.Output()
        self.addCleanup(self.out.stop)

    def _labels(
        self, metric: str, events: list[dict[str, Any]]
    ) -> set[tuple[Any, ...]]:
        with patch.object(prometheus, metric) as m:
            for event in events:
                self.out.write(event)
        return {c.args for c in m.labels.call_args_list}

    def test_usernames(self) -> None:
        events = [
            {"eventid": "cowrie.login.failed", "username": f"u{i}" + "x" * 5000}
            for i in range(self.COUNT)
        ]
        labels = self._labels("login_attempts", events)
        self.assertLessEqual(len(labels), prometheus.MAX_LABEL_VALUES + 1)
        self.assertLessEqual(
            max(len(user) for _, user in labels), prometheus.MAX_LABEL_LENGTH
        )

    def test_commands(self) -> None:
        events = [
            {"eventid": "cowrie.command.input", "input": f"c{i}"}
            for i in range(self.COUNT)
        ]
        labels = self._labels("commands_total", events)
        self.assertLessEqual(len(labels), prometheus.MAX_LABEL_VALUES + 1)

    def test_outbound_destinations(self) -> None:
        events = [
            {
                "eventid": "cowrie.direct-tcpip.request",
                "dst_ip": f"host{i}.example",
                "dst_port": i,
            }
            for i in range(self.COUNT)
        ]
        labels = self._labels("outbound_total", events)
        self.assertLessEqual(len(labels), prometheus.MAX_LABEL_VALUES + 1)

    def test_outbound_ports_of_one_long_host(self) -> None:
        """The client chooses the host of a direct-tcpip request. A host
        longer than a label must not hide the port from the bound."""
        host = "h" * (prometheus.MAX_LABEL_LENGTH + 6)
        events = [
            {"eventid": "cowrie.direct-tcpip.request", "dst_ip": host, "dst_port": i}
            for i in range(self.COUNT)
        ]
        labels = self._labels("outbound_total", events)
        self.assertLessEqual(len(labels), prometheus.MAX_LABEL_VALUES + 1)
        self.assertLessEqual(
            max(len(dst) for dst, _ in labels), prometheus.MAX_LABEL_LENGTH
        )

    def test_source_addresses(self) -> None:
        events = [
            {
                "eventid": "cowrie.session.connect",
                "session": f"s{i}",
                "src_ip": f"2001:db8::{i:x}",
            }
            for i in range(self.COUNT)
        ]
        labels = self._labels("source_ip_total", events)
        self.assertLessEqual(len(labels), prometheus.MAX_LABEL_VALUES + 1)

    def test_known_values_keep_their_label(self) -> None:
        events = [{"eventid": "cowrie.login.failed", "username": "root"}] * 3
        self.assertEqual(self._labels("login_attempts", events), {("fail", "root")})


if __name__ == "__main__":
    unittest.main()
