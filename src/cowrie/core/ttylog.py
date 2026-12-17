# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2021 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


"""
Should be compatible with user mode linux
"""

from __future__ import annotations

import hashlib
import shutil
import struct
import time

from twisted.logger import Logger

from cowrie.core.config import CowrieConfig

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


class LimitedRecorder:
    """Write one session's TTY log within ttylog_limit_size and
    ttylog_min_free. Once either is reached, or the disk refuses a write,
    nothing more is recorded for the session. The proxies record through
    this; the emulated shell enforces the same limits in
    LoggingServerProtocol and also ends the session at the size limit.
    Nothing is recorded until start() has opened the log."""

    sizeLimit: int = CowrieConfig.getint(
        "honeypot", "ttylog_limit_size", fallback=10485760
    )
    minFree: int = CowrieConfig.getint("honeypot", "ttylog_min_free", fallback=0)

    def __init__(self, logfile: str, directory: str) -> None:
        self.logfile = logfile
        self.directory = directory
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
        try:
            return shutil.disk_usage(self.directory).free >= self.minFree
        except OSError:
            return False

    def _stop(self, reason: str) -> int:
        self.recording = False
        _log.info(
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
            return self._stop("ttylog_limit_size reached")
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
