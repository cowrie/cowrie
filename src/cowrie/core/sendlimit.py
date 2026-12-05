# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Bounds how many sends an output plugin has in progress and waiting,
# ABOUTME: for plugins that send each event to a remote service.

from __future__ import annotations

from collections import deque
from typing import TYPE_CHECKING, Any

from twisted.internet import defer
from twisted.logger import Logger

if TYPE_CHECKING:
    from collections.abc import Callable

# Sends one plugin has in progress at once, and sends waiting behind them.
# One shell line can produce thousands of events in a moment; without these
# bounds each became an open connection at once, or a queue entry kept until
# the service caught up.
MAX_ACTIVE = 8
MAX_QUEUED = 1000

# Log the first dropped event and then every DROP_LOG_INTERVAL'th.
DROP_LOG_INTERVAL = 1000

_log = Logger()


class SendLimit:
    """
    Runs at most ``max_active`` sends at a time and keeps at most
    ``max_queued`` more waiting; a send past that is dropped and counted.
    A send is a function that starts the request and returns a Deferred
    that fires when it is done; it handles its own errors. The Deferred's
    result is discarded.
    """

    def __init__(
        self, name: str, max_active: int = MAX_ACTIVE, max_queued: int = MAX_QUEUED
    ) -> None:
        self.name = name
        self.max_active = max_active
        self.max_queued = max_queued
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
                defer.maybeDeferred(send).addBoth(self._done)
        finally:
            self._pumping = False

    def _done(self, _result: Any) -> None:
        self.active -= 1
        self._pump()
