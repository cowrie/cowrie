# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2021 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Writes, closes and stores session TTY logs in the user mode linux
# ABOUTME: format, within the configured size and free-space limits.

"""
Should be compatible with user mode linux
"""

from __future__ import annotations

import hashlib
import os
import shutil
import struct
import time
from typing import TYPE_CHECKING

from twisted.logger import Logger

from cowrie.core.config import CowrieConfig

if TYPE_CHECKING:
    from collections.abc import Callable

    from cowrie.core.events import EventLog

OP_OPEN, OP_CLOSE, OP_WRITE, OP_EXEC = 1, 2, 3, 4
TYPE_INPUT, TYPE_OUTPUT, TYPE_INTERACT = 1, 2, 3
TTYSTRUCT = "<iLiiLL"

# Free space is checked each time a log grows past a multiple of this.
FREE_SPACE_CHECK_INTERVAL = 1 << 20

_log = Logger()


def ttylog_open(logfile: str, stamp: float) -> None:
    """
    Initialize new tty log

    @param logfile: logfile name
    @param stamp: timestamp
    """
    # The directory may have been removed since it was set up.
    if directory := os.path.dirname(logfile):
        os.makedirs(directory, exist_ok=True)
    with open(logfile, "ab") as f:
        sec, usec = int(stamp), int(1000000 * (stamp - int(stamp)))
        f.write(struct.pack(TTYSTRUCT, OP_OPEN, 0, 0, 0, sec, usec))


def ttylog_write(
    logfile: str, length: int, direction: int, stamp: float, data: bytes
) -> None:
    """
    Write to tty log

    @param logfile: timestamp
    @param length: length
    @param direction: 0 or 1
    @param stamp: timestamp
    @param data: data
    """
    with open(logfile, "ab") as f:
        sec, usec = int(stamp), int(1000000 * (stamp - int(stamp)))
        f.write(struct.pack(TTYSTRUCT, OP_WRITE, 0, length, direction, sec, usec))
        f.write(data)


def ttylog_close(logfile: str, stamp: float) -> None:
    """
    Close tty log

    @param logfile: logfile name
    @param stamp: timestamp
    """
    with open(logfile, "ab") as f:
        sec, usec = int(stamp), int(1000000 * (stamp - int(stamp)))
        f.write(struct.pack(TTYSTRUCT, OP_CLOSE, 0, 0, 0, sec, usec))


def ttylog_inputhash(logfile: str) -> str:
    """
    Create unique hash of the input parts of tty log

    @param logfile: logfile name
    """
    ssize: int = struct.calcsize(TTYSTRUCT)
    inputbytes: bytes = b""

    with open(logfile, "rb") as fd:
        while 1:
            try:
                op: int
                _tty: int
                length: int
                direction: int
                _sec: int
                _usec: int
                op, _tty, length, direction, _sec, _usec = struct.unpack(
                    TTYSTRUCT, fd.read(ssize)
                )
                data: bytes = fd.read(length)
            except struct.error:
                break

            if op is OP_WRITE and direction is TYPE_OUTPUT:
                continue
            inputbytes = inputbytes + data

        shasum: str = hashlib.sha256(inputbytes).hexdigest()
        return shasum


def close_and_store(
    logfile: str,
    directory: str,
    events: EventLog | None,
    size: int,
    start_time: float,
) -> None:
    """Finish the TTY log ``logfile`` and store it in ``directory`` under the
    hash of its input; a log with the same input already stored is kept and
    this one deleted. Report it on ``events`` as cowrie.log.closed. A disk
    that refuses any step is logged; the session is over either way."""
    try:
        ttylog_close(logfile, time.time())
        shasum = ttylog_inputhash(logfile)
        shasumfile = os.path.join(directory, shasum)
        if os.path.exists(shasumfile):
            duplicate = True
            os.remove(logfile)
        else:
            duplicate = False
            os.rename(logfile, shasumfile)
            umask = os.umask(0)
            os.umask(umask)
            os.chmod(shasumfile, 0o666 & ~umask)
    except OSError as e:
        _log.error("Failed to close TTY log {ttylog}: {error}", ttylog=logfile, error=e)
        return
    if events:
        events.dispatch(
            "cowrie.log.closed",
            "Closing TTY Log: %(ttylog)s after %(duration_ms)d milliseconds",
            ttylog=shasumfile,
            size=size,
            shasum=shasum,
            duplicate=duplicate,
            duration_ms=round((time.time() - start_time) * 1000),
        )


class LimitedRecorder:
    """Write one session's TTY log within ttylog_limit_size and
    ttylog_min_free. Once either is reached, or the disk refuses a write,
    nothing more is recorded for the session. ``on_size_limit`` is called
    once the log reaches ttylog_limit_size: the emulated shell ends the
    session there, the proxies let it go on. Nothing is recorded until
    start() has opened the log."""

    sizeLimit: int = CowrieConfig.getint(
        "honeypot", "ttylog_limit_size", fallback=10485760
    )
    minFree: int = CowrieConfig.getint("honeypot", "ttylog_min_free", fallback=0)

    def __init__(
        self,
        logfile: str,
        directory: str,
        on_size_limit: Callable[[], None] | None = None,
    ) -> None:
        self.logfile = logfile
        self.directory = directory
        self.on_size_limit = on_size_limit
        self.written = 0
        self.recording = False

    def start(self, stamp: float) -> bool:
        """Open the log, unless its filesystem is short of space or refuses
        the file; the session then runs unrecorded. Returns whether the log
        is open."""
        if not self.space_available():
            _log.error(
                "Not recording TTY log {ttylog}: free space below ttylog_min_free",
                ttylog=self.logfile,
            )
            return False
        try:
            ttylog_open(self.logfile, stamp)
        except OSError as e:
            _log.error(
                "Failed to open TTY log {ttylog}: {error}",
                ttylog=self.logfile,
                error=e,
            )
            return False
        self.recording = True
        return True

    def space_available(self) -> bool:
        """Whether the log's filesystem has ttylog_min_free bytes free."""
        if not self.minFree:
            return True
        path = self.directory
        if not os.path.exists(path):
            path = os.path.abspath(path)
            while not os.path.exists(path):
                parent = os.path.dirname(path)
                if parent == path:
                    return False
                path = parent
        try:
            return shutil.disk_usage(path).free >= self.minFree
        except OSError:
            return False

    def _stop(self, reason: str) -> int:
        """Stop recording because the disk is short of space or refused a
        write: an error the operator should see."""
        self.recording = False
        _log.error(
            "Stopped recording TTY log {ttylog}: {reason}",
            ttylog=self.logfile,
            reason=reason,
        )
        return 0

    def write(self, direction: int, data: bytes) -> int:
        """Record ``data``; returns how many bytes went into the log."""
        if not self.recording:
            return 0
        written = self.written + len(data)
        if self.sizeLimit and written > self.sizeLimit:
            self.recording = False
            _log.info(
                "Stopped recording TTY log {ttylog}: ttylog_limit_size reached",
                ttylog=self.logfile,
            )
            if self.on_size_limit is not None:
                self.on_size_limit()
            return 0
        if (
            self.written // FREE_SPACE_CHECK_INTERVAL
            != written // FREE_SPACE_CHECK_INTERVAL
            and not self.space_available()
        ):
            return self._stop("free space below ttylog_min_free")
        try:
            ttylog_write(self.logfile, len(data), direction, time.time(), data)
        except OSError as e:
            return self._stop(f"write failed: {e}")
        self.written = written
        return len(data)
