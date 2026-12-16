# SPDX-FileCopyrightText: 2025 Erik Belak
# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Cowrie Prometheus output.

[output_prometheus]
enabled = true
port    = 9000
"""

from __future__ import annotations

import socket
import time
from typing import Any

from prometheus_client import Counter, Gauge, Histogram, start_http_server
from twisted.internet import reactor, task
from twisted.logger import Logger

import cowrie.core.output
from cowrie.core.config import CowrieConfig

# ────────────────────────────────────────────
#  Metric objects
# ────────────────────────────────────────────
BUCKETS_LEN = (0, 4, 8, 12, 16, 20, 40)
BUCKETS_DUR = (1, 5, 15, 30, 60, 120, 300, 900, 1800, 3600)

sessions_total = Counter(
    "cowrie_sessions_total", "Total SSH/Telnet sessions", ["transport", "sensor"]
)
sessions_active = Gauge(
    "cowrie_sessions_active", "Active sessions", ["transport", "sensor"]
)
session_duration = Histogram(
    "cowrie_session_duration_seconds",
    "Session duration seconds",
    ["transport"],
    buckets=BUCKETS_DUR,
)
source_ip_total = Counter(
    "cowrie_source_ip_total", "Sessions per source IP", ["ip", "asn_country"]
)

source_ip_card = Gauge(
    "cowrie_source_ip_cardinality", "Unique source IPs seen", ["interval"]
)

login_attempts = Counter(
    "cowrie_login_attempts_total", "Login attempts", ["result", "username"]
)
password_length = Histogram(
    "cowrie_password_length", "Password length histogram", buckets=BUCKETS_LEN
)

commands_total = Counter(
    "cowrie_command_total", "Commands executed", ["command", "sensor"]
)

dl_bytes_total = Counter(
    "cowrie_file_download_bytes_total", "Downloaded bytes", ["protocol", "sensor"]
)
dl_time_hist = Histogram(
    "cowrie_file_download_time_seconds",
    "File download duration",
    ["protocol"],
    buckets=BUCKETS_DUR,
)

outbound_total = Counter(
    "cowrie_connection_outbound_total",
    "Outbound direct‑tcpip connections",
    ["dst_ip", "dst_port"],
)

# Label values taken from what the client sends (usernames, commands,
# addresses) are bounded: every distinct value is a time series the client
# library keeps, and serves on every scrape, for the life of the process.
# Past MAX_LABEL_VALUES distinct values per metric, new ones count as
# OTHER_LABEL; each value is cut to MAX_LABEL_LENGTH characters.
MAX_LABEL_VALUES = 1000
MAX_LABEL_LENGTH = 64
OTHER_LABEL = "other"

loop_lag_hist = Histogram("cowrie_event_loop_lag_seconds", "Twisted reactor lag (s)")
py_exceptions = Counter(
    "cowrie_python_exceptions_total", "Uncaught Python exceptions", ["exception"]
)


class Output(cowrie.core.output.Output):
    _log = Logger()

    def start(self) -> None:
        self.host_label = CowrieConfig.get(
            "honeypot", "hostname", fallback=socket.gethostname()
        )
        port = CowrieConfig.getint("output_prometheus", "port", fallback=9000)
        addr = CowrieConfig.get("output_prometheus", "address", fallback="::")
        self.debug = CowrieConfig.getboolean(
            "output_prometheus", "debug", fallback=False
        )
        start_http_server(port, addr=addr)

        if self.debug:
            self._log.info("[Prometheus] Exporter started on port: {port}", port=port)
            self._log.info("[Prometheus] Host label: {label}", label=self.host_label)

        # Helper structures
        self._start_times: dict[str, float] = {}
        self._label_values: dict[str, set[str | tuple[str, str]]] = {}
        self._srcip_seen_5m: set[str] = set()
        self._srcip_seen_60m: set[str] = set()

        # Periodic callbacks for event-loop lag & unique-IP gauges. These are
        # what publish and then reset the rolling windows below: without them
        # the sets grow for every source IP ever seen and the gauges never
        # leave their default value.
        self._loops = [
            (5, task.LoopingCall(self._report_loop_lag)),
            (300, task.LoopingCall(self._flush_unique_ip_gauges, 300, "5m")),
            (3600, task.LoopingCall(self._flush_unique_ip_gauges, 3600, "1h")),
        ]
        for interval, loop in self._loops:
            loop.start(interval, now=False)

    def write(self, event: dict[str, Any]) -> None:
        try:
            eid = event["eventid"]

            if self.debug:
                self._log.info("[Prometheus] Event: {eventid}", eventid=eid)

            if eid == "cowrie.session.connect":
                self._on_session_connect(event)

            elif eid == "cowrie.session.closed":
                self._on_session_closed(event)

            elif eid in ("cowrie.login.success", "cowrie.login.failed"):
                self._on_login(event, success=eid.endswith("success"))

            elif eid == "cowrie.command.input":
                self._on_command(event)

            elif eid == "cowrie.session.file_download":
                self._on_download(event)

            elif eid == "cowrie.direct-tcpip.request":
                self._on_outbound(event)

            if eid == "cowrie.session.connect":
                ip = event.get("src_ip")
                if ip:
                    self._srcip_seen_5m.add(ip)
                    self._srcip_seen_60m.add(ip)

        except Exception as e:
            if self.debug:
                self._log.info("[Prometheus] Exception: {error}", error=e)
            py_exceptions.labels(exception=e.__class__.__name__).inc()

    def _on_session_connect(self, ev: dict[str, Any]) -> None:
        transport = ev.get("protocol", "ssh")
        sensor = self.host_label
        sid = ev["session"]
        sessions_total.labels(transport, sensor).inc()
        sessions_active.labels(transport, sensor).inc()
        self._start_times[sid] = ev["time"] if "time" in ev else time.time()

        ip = str(ev.get("src_ip", "unknown"))
        asn = str(ev.get("src_persist_as", "UNK"))
        source_ip_total.labels(*self._label_pair("source_ip", ip, asn)).inc()

    def _on_session_closed(self, ev: dict[str, Any]) -> None:
        sid = ev["session"]
        transport = ev.get("protocol", "ssh")
        sensor = self.host_label

        sessions_active.labels(transport, sensor).dec()

        start_ts = self._start_times.pop(sid, None)
        if start_ts:
            session_duration.labels(transport).observe(time.time() - start_ts)

    def _on_login(self, ev: dict[str, Any], *, success: bool) -> None:
        res = "success" if success else "fail"
        user = self._label("username", str(ev.get("username", "unknown")))
        passwd = ev.get("password", "")
        login_attempts.labels(res, user).inc()
        if passwd:
            password_length.observe(len(str(passwd)))

    def _on_command(self, ev: dict[str, Any]) -> None:
        cmd = self._label(
            "command", ev.get("input", "").strip().split(" ")[0][:30]
        )  # first token
        commands_total.labels(cmd, self.host_label).inc()

    def _on_download(self, ev: dict[str, Any]) -> None:
        proto = ev.get("shasum", "").split(":")[0] or "unknown"
        size = int(ev.get("len", 0))
        dtime = float(ev.get("duration", 0))
        dl_bytes_total.labels(proto, self.host_label).inc(size)
        dl_time_hist.labels(proto).observe(dtime)

    def _on_outbound(self, ev: dict[str, Any]) -> None:
        dst_ip = str(ev.get("dst_ip", "unknown"))
        dst_port = str(ev.get("dst_port", "0"))
        outbound_total.labels(*self._label_pair("outbound", dst_ip, dst_port)).inc()

    def _label(self, metric: str, value: str) -> str:
        """The label value to use for ``value`` (see MAX_LABEL_VALUES)."""
        value = value[:MAX_LABEL_LENGTH]
        return value if self._admit(metric, value) else OTHER_LABEL

    def _label_pair(self, metric: str, first: str, second: str) -> tuple[str, str]:
        """The two label values to use for a series with two client-chosen
        labels. Each is cut before the pair is counted, so a long first value
        cannot hide the second from the bound."""
        pair = (first[:MAX_LABEL_LENGTH], second[:MAX_LABEL_LENGTH])
        return pair if self._admit(metric, pair) else (OTHER_LABEL, OTHER_LABEL)

    def _admit(self, metric: str, key: str | tuple[str, str]) -> bool:
        """Whether ``key`` gets a series of its own: it has one already, or
        the metric has fewer than MAX_LABEL_VALUES."""
        seen = self._label_values.setdefault(metric, set())
        if key in seen:
            return True
        if len(seen) >= MAX_LABEL_VALUES:
            return False
        seen.add(key)
        return True

    def _report_loop_lag(self) -> None:
        before = time.time()
        reactor.callLater(0, lambda: loop_lag_hist.observe(time.time() - before))

    def _flush_unique_ip_gauges(self, interval_sec: int, label: str) -> None:
        """Publish the window's unique source-IP count and start a new one."""
        s = self._srcip_seen_5m if interval_sec == 300 else self._srcip_seen_60m
        source_ip_card.labels(label).set(len(s))
        s.clear()

    def stop(self):
        for _interval, loop in getattr(self, "_loops", []):
            if loop.running:
                loop.stop()
