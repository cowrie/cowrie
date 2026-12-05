# SPDX-FileCopyrightText: 2019 Guilherme Borges <guilhermerosasborges@gmail.com>
# SPDX-FileCopyrightText: 2016 Thomas Nicholson <tnnich@googlemail.com>
# SPDX-FileCopyrightText: 2021-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import os
import time

from twisted.logger import Logger

from cowrie.core import ttylog
from cowrie.core.config import CowrieConfig
from cowrie.ssh_proxy.protocols import base_protocol

# Most bytes kept of one command line for the cowrie.command.input event,
# the default of [shell] max_input_size. The line grows until the client
# sends Enter, and inserting at the cursor costs its length.
MAX_COMMAND_INPUT = 16384


class Term(base_protocol.BaseProtocol):
    _log = Logger()

    def __init__(self, uuid, chan_name, ssh, channelId):
        super().__init__(uuid, chan_name, ssh)

        self.command: bytearray = bytearray()
        self.pointer: int = 0
        self.tabPress: bool = False
        self.upArrow: bool = False

        self.transportId: int = ssh.server.transportId
        self.channelId: int = channelId
        self.events = ssh.server.events

        self.startTime: float = time.time()
        self.ttylogPath: str = CowrieConfig.get("honeypot", "ttylog_path")
        self.ttylogEnabled: bool = CowrieConfig.getboolean(
            "honeypot", "ttylog", fallback=True
        )
        self.ttylogSize: int = 0

        if self.ttylogEnabled:
            self.ttylogFile = "{}/{}-{}-{}i.log".format(
                self.ttylogPath, time.strftime("%Y%m%d-%H%M%S"), uuid, self.channelId
            )
            ttylog.ttylog_open(self.ttylogFile, self.startTime)

    def channel_closed(self) -> None:
        if self.ttylogEnabled:
            ttylog.ttylog_close(self.ttylogFile, time.time())
            shasum = ttylog.ttylog_inputhash(self.ttylogFile)
            shasumfile = os.path.join(self.ttylogPath, shasum)

            if os.path.exists(shasumfile):
                duplicate = True
                os.remove(self.ttylogFile)
            else:
                duplicate = False
                os.rename(self.ttylogFile, shasumfile)
                umask = os.umask(0)
                os.umask(umask)
                os.chmod(shasumfile, 0o666 & ~umask)

            if self.events:
                self.events.dispatch(
                    "cowrie.log.closed",
                    "Closing TTY Log: %(ttylog)s after %(duration_ms)d milliseconds",
                    ttylog=shasumfile,
                    size=self.ttylogSize,
                    shasum=shasum,
                    duplicate=duplicate,
                    duration_ms=round((time.time() - self.startTime) * 1000),
                )

    def _insert(self, byte: bytes) -> bool:
        """Insert one typed byte at the cursor, unless the line is already
        MAX_COMMAND_INPUT long. Returns whether it went in."""
        if len(self.command) >= MAX_COMMAND_INPUT:
            return False
        self.command[self.pointer : self.pointer] = byte
        return True

    def parse_packet(self, parent: str, data: bytes) -> None:
        # The packet is walked with an index rather than by slicing the bytes
        # already handled off its front, which copies the rest of the packet
        # once per byte.
        self.data: bytes = data
        n = len(data)
        i = 0

        if parent == "[SERVER]":
            while i < n:
                byte = data[i : i + 1]
                # If Tab Pressed
                if byte == b"\x09":
                    self.tabPress = True
                    i += 1
                # If Backspace Pressed
                elif byte == b"\x7f" or byte == b"\x08":
                    if self.pointer > 0:
                        # A slice, as the cursor can stand past the end.
                        del self.command[self.pointer - 1 : self.pointer]
                        self.pointer -= 1
                    i += 1
                # If enter or ctrl+c or newline
                elif byte == b"\x0d" or byte == b"\x03" or byte == b"\x0a":
                    if byte == b"\x03":
                        self.command += b"^C"

                    i += 1

                    try:
                        if self.command and self.events:
                            self.events.dispatch(
                                "cowrie.command.input",
                                "CMD: %(input)s",
                                input=self.command.decode("utf8"),
                            )
                    except UnicodeDecodeError:
                        self._log.error(
                            "Unusual execcmd: {command!r}", command=bytes(self.command)
                        )

                    self.command = bytearray()
                    self.pointer = 0
                # If Home Pressed
                elif data.startswith(b"\x1b\x4f\x48", i):
                    self.pointer = 0
                    i += 3
                # If End Pressed
                elif data.startswith(b"\x1b\x4f\x46", i):
                    self.pointer = len(self.command)
                    i += 3
                # If Right Pressed
                elif data.startswith(b"\x1b\x5b\x43", i):
                    if self.pointer != len(self.command):
                        self.pointer += 1
                    i += 3
                # If Left Pressed
                elif data.startswith(b"\x1b\x5b\x44", i):
                    if self.pointer != 0:
                        self.pointer -= 1
                    i += 3
                # If up or down arrow
                elif data.startswith(b"\x1b\x5b\x41", i) or data.startswith(
                    b"\x1b\x5b\x42", i
                ):
                    self.upArrow = True
                    i += 3
                else:
                    if self._insert(byte):
                        self.pointer += 1
                    i += 1
            self.data = b""

            if self.ttylogEnabled:
                self.ttylogSize += len(data)
                ttylog.ttylog_write(
                    self.ttylogFile,
                    len(data),
                    ttylog.TYPE_OUTPUT,
                    time.time(),
                    data,
                )

        elif parent == "[CLIENT]":
            if self.tabPress:
                if not data.startswith(b"\x0d"):
                    if data != b"\x07":
                        room = MAX_COMMAND_INPUT - len(self.command)
                        if room > 0:
                            self.command += data[:room]
                self.tabPress = False

            if self.upArrow:
                while i < n:
                    byte = data[i : i + 1]
                    # Backspace
                    if byte == b"\x08":
                        del self.command[-1:]
                        self.pointer -= 1
                        i += 1
                    # ESC[K - Clear Line
                    elif data.startswith(b"\x1b\x5b\x4b", i):
                        del self.command[self.pointer :]
                        i += 3
                    elif byte == b"\x0d":
                        self.pointer = 0
                        i += 1
                    # Right Arrow
                    elif data.startswith(b"\x1b\x5b\x43", i):
                        self.pointer += 1
                        i += 3
                    elif (
                        data.startswith(b"\x1b\x5b", i)
                        and data[i + 3 : i + 3] == b"\x50"
                    ):
                        i += 4
                    # Needed?!
                    elif byte != b"\x07" and byte != b"\x0d":
                        if self._insert(byte):
                            self.pointer += 1
                        i += 1
                    else:
                        self.pointer += 1
                        i += 1
                self.data = b""

                self.upArrow = False

            if self.ttylogEnabled:
                self.ttylogSize += len(data)
                ttylog.ttylog_write(
                    self.ttylogFile,
                    len(data),
                    ttylog.TYPE_INPUT,
                    time.time(),
                    data,
                )
