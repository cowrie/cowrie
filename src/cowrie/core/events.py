# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Session-scoped event pipeline: EventLog emitters bound to a session
# ABOUTME: deliver attacker-activity events through one enriching dispatcher.

"""
Events are structured records of attacker behavior, delivered to output
sinks (the configured output plugins and the console renderer) with their
session identity bound at the point of emission. Diagnostic logging is a
separate concern and stays on the Twisted log. See docs/EVENT_PIPELINE.rst
for the design.
"""

from __future__ import annotations

import socket
import time
from os import environ
from typing import TYPE_CHECKING, Any

from twisted.logger import Logger, formatTime

from cowrie.core.config import CowrieConfig
from cowrie.core.output import convert

if TYPE_CHECKING:
    from collections.abc import Callable

# Pipeline diagnostics (sink failures) log under this module's namespace;
# the rendered event lines carry their own so operators can control their
# verbosity independently (log_level_cowrie.events).
_log = Logger()
_console_log = Logger(namespace="cowrie.events")

# Log every FAILURE_LOG_INTERVAL'th delivery failure per sink after the
# first, so an unreachable database does not turn every event into an
# error line.
FAILURE_LOG_INTERVAL = 100

# Most bytes the proxies keep of one typed command line for the
# cowrie.command.input event, the default of [shell] max_input_size. The
# line grows until the client sends Enter, so it needs a bound.
MAX_COMMAND_INPUT = 16384


def _sink_failure_line(message: str) -> None:
    """Default diagnostic emitter for sink failures. The message is data,
    not a format string: exception text may contain braces."""
    _log.error("{log_message}", log_message=message)


def printable(message: str) -> str:
    """Show each character that does not print as a Python escape (\\n,
    \\x1b, \\u200b), so one event stays one line and attacker input cannot
    drive the terminal of an operator reading the log."""
    return "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii")
        for c in message
    )


def _console_line(message: str, system: str = "-") -> None:
    """Default emitter for rendered event lines: the diagnostic log, with
    the session identity as the line's system prefix. The message is data,
    not a format string: it interpolates attacker-controlled fields."""
    _console_log.info("{log_message}", log_message=message, log_system=system)


class EventDispatcher:
    """
    Delivers events to every sink, enriching each event exactly once and
    isolating sink failures from each other and from the emitting session.
    """

    def __init__(
        self,
        sinks: list[Any],
        logmsg: Callable[..., None] = _sink_failure_line,
    ) -> None:
        self.sinks = sinks
        self.logmsg = logmsg
        self.sensor: str = CowrieConfig.get(
            "honeypot", "sensor_name", fallback=socket.gethostname()
        )
        self.uuid: str = CowrieConfig.get("honeypot", "uuid", fallback="unknown")
        # The Z suffix (Zulu) only when running in UTC; a local-time
        # timestamp carries its numeric offset instead.
        self.timeFormat: str
        if environ.get("TZ") == "UTC":
            self.timeFormat = "%Y-%m-%dT%H:%M:%S.%fZ"
        else:
            self.timeFormat = "%Y-%m-%dT%H:%M:%S.%f%z"
        self.stopped: bool = False
        # Delivery bookkeeping, also the hook for pipeline observability.
        self.dispatched: int = 0
        self.dropped_after_stop: int = 0
        self.failures: dict[int, int] = {}  # id(sink) -> failure count

    def dispatch(self, event: dict[str, Any]) -> None:
        if self.stopped:
            self.dropped_after_stop += 1
            return

        ev: dict[str, Any] = convert(event)
        ev["sensor"] = self.sensor
        ev["uuid"] = self.uuid
        if "time" not in ev:
            ev["time"] = time.time()
        ev["timestamp"] = formatTime(ev["time"], timeFormat=self.timeFormat)

        if "format" in ev and "message" not in ev:
            try:
                ev["message"] = ev["format"] % ev
                del ev["format"]
            except (KeyError, TypeError, ValueError):
                ev["message"] = ev["format"]

        self.dispatched += 1
        # Output plugins' write() assumes session attribution (every event
        # in the OUTPUT schema carries one); operational events without a
        # session go only to sinks that accept them (the console renderer).
        sessionless = "session" not in ev
        sinks = [
            sink
            for sink in self.sinks
            if not sessionless or getattr(sink, "accepts_sessionless", False)
        ]
        for i, sink in enumerate(sinks):
            try:
                # Each sink owns its copy, nested containers included:
                # several output plugins mutate the event they receive,
                # which must not corrupt what the sinks after them see.
                # convert() rebuilds dicts and lists recursively, so it
                # doubles as the per-sink deep copy; the last sink takes
                # the enriched event itself, which no one else holds.
                sink.write(ev if i == len(sinks) - 1 else convert(ev))
            except Exception as e:  # one sink must not stop the rest
                count = self.failures.get(id(sink), 0) + 1
                self.failures[id(sink)] = count
                if count == 1 or count % FAILURE_LOG_INTERVAL == 0:
                    self.logmsg(
                        f"Event sink {sink.__class__.__name__} failed"
                        f" ({count} failures): {e}"
                    )

    def registerShutdown(self, reactor: Any) -> None:
        """Stop only after reactor teardown: connections closed during
        shutdown still emit their final events (ttylog closed, stdin
        capture); the stopped-guard is for deferreds firing later still."""
        reactor.addSystemEventTrigger("after", "shutdown", self.stop)

    def stop(self) -> None:
        """Drop events dispatched during shutdown instead of raising into
        reactor teardown."""
        self.stopped = True


class EventLog:
    """
    Emits events for one attacker connection, with the session identity
    bound at creation so an event is attributable from any execution
    context -- including a deferred callback that outlives the session.
    """

    def __init__(self, dispatcher: EventDispatcher, **identity: Any) -> None:
        self.dispatcher = dispatcher
        self.identity = identity
        self._closed: bool = False
        self._root: EventLog = self

    # Attribution keys the bound identity always wins over emitter fields:
    # attacker-influenced values (a direct-tcpip request's claimed
    # originator) must not masquerade as the connection's source.
    AUTHORITATIVE = ("session", "src_ip", "protocol")

    def dispatch(self, eventid: str, fmt: str, **fields: Any) -> None:
        event: dict[str, Any] = dict(self.identity)
        event.update(fields)
        for key in self.AUTHORITATIVE:
            if key in self.identity:
                event[key] = self.identity[key]
        event["eventid"] = eventid
        event["format"] = fmt
        if self._root._closed:
            event["late"] = True
        self.dispatcher.dispatch(event)

    def child(self, **extra: Any) -> EventLog:
        """A derived emitter (e.g. one SSH channel) that adds ``extra`` to
        every event and follows this connection's closed state."""
        derived = EventLog(self.dispatcher, **{**self.identity, **extra})
        derived._root = self._root
        return derived

    def session_closed(
        self, duration_ms: int, *, bytes_in: int, bytes_out: int
    ) -> None:
        """Announce the connection's end and mark the emitter closed."""
        self.dispatch(
            "cowrie.session.closed",
            "Connection lost after %(duration_ms)d milliseconds",
            duration_ms=duration_ms,
            bytes_in=bytes_in,
            bytes_out=bytes_out,
        )
        self.close()

    def close(self) -> None:
        """The connection ended: events dispatched from now on are late.

        This closes the whole connection's emitter, including on a child:
        only the owning transport calls it. A channel closing is not a
        session end and needs no call here.
        """
        self._root._closed = True


def transport_events(
    factory: Any,
    transport: Any,
    *,
    session: str,
    protocol: str,
    src_ip: str | None = None,
) -> EventLog | None:
    """The session EventLog for a listening transport, bound to the
    connection's endpoints and announcing it with cowrie.session.connect,
    or None when the running application provides no dispatcher. src_ip
    defaults to the connection peer; the SSH transport passes its
    IPv4-normalized form instead."""
    dispatcher = getattr(getattr(factory, "tac", None), "dispatcher", None)
    if dispatcher is None:
        return None
    peer = transport.getPeer()
    host = transport.getHost()
    events = EventLog(
        dispatcher,
        session=session,
        protocol=protocol,
        src_ip=src_ip if src_ip is not None else peer.host,
        src_port=peer.port,
        dst_ip=host.host,
        dst_port=host.port,
    )
    events.dispatch(
        "cowrie.session.connect",
        "New connection: %(src_ip)s:%(src_port)s (%(dst_ip)s:%(dst_port)s)"
        " [session: %(session)s]",
    )
    return events


class ConsoleRenderer:
    """
    Renders each event's message into the diagnostic log, prefixed with the
    session's identity so the line is attributable no matter which execution
    context emitted the event.
    """

    # Session-less operational events still deserve their log line.
    accepts_sessionless = True

    def __init__(self, logmsg: Callable[..., None] = _console_line) -> None:
        self.logmsg = logmsg

    def write(self, event: dict[str, Any]) -> None:
        message = event.get("message", "")
        if not message:
            # Some events (cowrie.session.params) carry data only; a blank
            # line per session is just log noise.
            return
        system = "{},{},{}".format(
            event.get("protocol", "-"),
            event.get("session", "-"),
            event.get("src_ip", "-"),
        )
        self.logmsg(printable(message), system=system)
