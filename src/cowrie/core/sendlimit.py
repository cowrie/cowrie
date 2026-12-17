# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Bounds how many sends an output plugin has in progress and waiting,
# ABOUTME: for plugins that send each event to a remote service.

from __future__ import annotations

from collections import deque
from typing import TYPE_CHECKING, Any

from twisted.internet import defer, reactor
from twisted.logger import Logger
from twisted.python.failure import Failure

if TYPE_CHECKING:
    from collections.abc import Callable

    from twisted.internet.interfaces import IReactorTime

# Sends one plugin has in progress at once, and sends waiting behind them.
# One shell line can produce thousands of events in a moment; without these
# bounds each became an open connection at once, or a queue entry kept until
# the service caught up.
MAX_ACTIVE = 8
MAX_QUEUED = 1000
# Longest one send may take, in seconds. A service that accepts the
# connection and then goes silent would otherwise hold a place for good.
SEND_TIMEOUT = 30.0

# Log the first dropped event and then every DROP_LOG_INTERVAL'th.
DROP_LOG_INTERVAL = 1000

_log = Logger()


class SendLimit:
    """
    Runs at most ``max_active`` sends at a time and keeps at most
    ``max_queued`` more waiting; a send past that is dropped and counted.
    A send is a function that starts the request and returns a Deferred
    that fires when it is done; it handles its own errors. The Deferred's
    result is discarded. A send still running after ``timeout`` seconds is
    cancelled, and a failure the send left unhandled is logged.
    """

    def __init__(
        self,
        name: str,
        max_active: int = MAX_ACTIVE,
        max_queued: int = MAX_QUEUED,
        timeout: float = SEND_TIMEOUT,
        clock: IReactorTime | None = None,
    ) -> None:
        self.name = name
        self.max_active = max_active
        self.max_queued = max_queued
        self.timeout = timeout
        self.clock: IReactorTime = clock if clock is not None else reactor
        self.active = 0
        self.dropped = 0
        self.queue: deque[Callable[[], Any]] = deque()
        self._pumping = False

    def submit(self, send: Callable[[], Any]) -> None:
        if len(self.queue) >= self.max_queued:
            self.dropped += 1
            if self.dropped == 1 or self.dropped % DROP_LOG_INTERVAL == 0:
                _log.warn(
                    "Output {name}: {dropped} events not sent, the service does not keep up",
                    name=self.name,
                    dropped=self.dropped,
                )
            return
        self.queue.append(send)
        self._pump()

    def _pump(self) -> None:
        # A send that completes at once calls _done() from inside this
        # loop; the flag keeps that from starting the next one recursively.
        if self._pumping:
            return
        self._pumping = True
        try:
            while self.queue and self.active < self.max_active:
                send = self.queue.popleft()
                self.active += 1
                d = defer.maybeDeferred(send)
                d.addTimeout(self.timeout, self.clock)
                d.addBoth(self._done)
        finally:
            self._pumping = False

    def _done(self, result: Any) -> None:
        if isinstance(result, Failure):
            if result.check(defer.TimeoutError):
                _log.warn(
                    "Output {name}: a send took longer than {timeout} seconds; cancelled",
                    name=self.name,
                    timeout=self.timeout,
                )
            else:
                _log.warn(
                    "Output {name}: send failed: {error}",
                    name=self.name,
                    error=result.getErrorMessage(),
                )
        self.active -= 1
        self._pump()
