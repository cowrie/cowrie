# SPDX-FileCopyrightText: 2009-2011 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt
import re
from typing import TYPE_CHECKING, Any

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


# GNU size suffixes accepted by head and tail counts.
_COUNT_SUFFIXES = {
    "": 1,
    "b": 512,
    "kB": 1000,
    "k": 1024,
    "K": 1024,
    "KiB": 1024,
    "MB": 1000**2,
    "M": 1024**2,
    "MiB": 1024**2,
    "GB": 1000**3,
    "G": 1024**3,
    "GiB": 1024**3,
}


def _parse_count(text: str) -> tuple[str, int] | None:
    """Parse a head/tail count: an optional sign ("-" or "+"), digits and a
    GNU size suffix. Returns (sign, value), or None when it is invalid."""
    match = re.fullmatch(r"([-+]?)(\d+)([A-Za-z]*)", text)
    if not match or match.group(3) not in _COUNT_SUFFIXES:
        return None
    return match.group(1), int(match.group(2)) * _COUNT_SUFFIXES[match.group(3)]


def _split_lines(data: bytes) -> list[bytes]:
    """Split into lines that keep their newline; a final line without one
    stays without one."""
    parts = data.split(b"\n")
    lines = [part + b"\n" for part in parts[:-1]]
    if parts[-1]:
        lines.append(parts[-1])
    return lines


class _HeadTail(HoneyPotCommand):
    """The shared option handling and file loop of head and tail."""

    consumes_stdin = True
    name: str

    # Count mode ("lines" or "bytes"), its sign as typed and its value.
    mode: str = "lines"
    sign: str = ""
    count: int = 10
    header_written: bool = False
    # Bytes still to take from the shell's input, and those taken so far.
    raw_remaining: int | None = None
    raw_data: bytearray

    def select(self, data: bytes) -> bytes:
        raise NotImplementedError

    def selects_nothing(self) -> bool:
        """Whether the count rules out any output, so that no input is
        opened and no header or error is printed."""
        return False

    def start(self) -> None:
        args = list(self.args)
        # The obsolete "-NUM" form (and "+NUM" for tail) as the first
        # argument, with an optional "c" (bytes) or "l" (lines) suffix.
        # For head, "+NUM" is a file name, as in GNU head.
        if args:
            obsolete = re.fullmatch(r"([-+])(\d+)([cl]?)", args[0])
            if obsolete and (obsolete.group(1) == "-" or self.name == "tail"):
                sign, digits, unit = obsolete.groups()
                option = "-c" if unit == "c" else "-n"
                value = f"+{digits}" if sign == "+" else digits
                args[0:1] = [option, value]
        try:
            optlist, files = getopt.gnu_getopt(
                args,
                "c:n:qvfF",
                ["bytes=", "lines=", "quiet", "silent", "verbose", "follow"],
            )
        except getopt.GetoptError as err:
            self.errorWrite(
                f"{self.name}: invalid option -- '{err.opt}'\n"
                f"Try '{self.name} --help' for more information.\n"
            )
            self.exit_code = 1
            self.exit()
            return

        headers = len(files) > 1
        for opt, value in optlist:
            if opt in ("-q", "--quiet", "--silent"):
                headers = False
            elif opt in ("-v", "--verbose"):
                headers = True
            elif opt in ("-n", "--lines", "-c", "--bytes"):
                mode = "lines" if opt in ("-n", "--lines") else "bytes"
                parsed = _parse_count(value)
                if parsed is None:
                    self.errorWrite(
                        f"{self.name}: invalid number of {mode}: '{value}'\n"
                    )
                    self.exit_code = 1
                    self.exit()
                    return
                self.mode = mode
                self.sign, self.count = parsed

        # A tail that follows its files opens them whatever the count.
        follows = any(opt in ("-f", "-F", "--follow") for opt, _ in optlist)
        if self.selects_nothing() and not follows:
            self.exit()
            return

        if files:
            for name in files:
                self.write_file(name, headers)
        elif self.input_data is not None:
            if headers:
                self.write_header("standard input")
            self.writeBytes(self.select(self.input_data))
        else:
            # Reading the shell's own input: wait for its end, or, for
            # "head -c N" on a pipe, for N bytes (see raw_stdin_wanted).
            if self.reads_counted_bytes():
                self.raw_remaining = self.count
                self.raw_data = bytearray()
                if self.count == 0:
                    self.exit()
            return
        self.exit()

    def reads_counted_bytes(self) -> bool:
        """Whether this command reads a fixed number of bytes from its input
        and leaves the rest to the shell."""
        return False

    def raw_stdin_wanted(self) -> int:
        """How many more bytes this command takes, unchanged, from the pipe
        the shell reads its commands from; 0 when it takes none."""
        return self.raw_remaining or 0

    def rawStdinReceived(self, data: bytes) -> None:
        """Take bytes of the shell's input as data, not as command lines."""
        if not self.raw_remaining:
            return
        take = data[: self.raw_remaining]
        self.raw_data += take
        self.raw_remaining -= len(take)
        if self.raw_remaining == 0:
            self.finish_raw()

    def finish_raw(self) -> None:
        """Write what was read from the shell's input and end."""
        self.raw_remaining = 0
        self.writeBytes(bytes(self.raw_data))
        self.raw_data = bytearray()
        self.exit()

    def write_header(self, name: str) -> None:
        prefix = "\n" if self.header_written else ""
        self.write(f"{prefix}==> {name} <==\n")
        self.header_written = True

    def write_file(self, name: str, headers: bool) -> None:
        if name == "-":
            if headers:
                self.write_header("standard input")
            data = self.input_data or b""
            self.input_data = b""
            self.writeBytes(self.select(data))
            return
        path = self.fs.resolve_path(name, self.cwd)
        if self.fs.isdir(path):
            if headers:
                self.write_header(name)
            self.errorWrite(f"{self.name}: error reading '{name}': Is a directory\n")
            self.exit_code = 1
            return
        try:
            contents = self.fs.file_contents(path)
        except fs.FileNotFound:
            self.errorWrite(
                f"{self.name}: cannot open '{name}' for reading: "
                "No such file or directory\n"
            )
            self.exit_code = 1
            return
        if headers:
            self.write_header(name)
        self.writeBytes(self.select(contents))

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm=self.name,
            input=line,
        )

    def eofReceived(self) -> None:
        if self.raw_remaining:
            # The input ended before the count: what came is written.
            self.finish_raw()
            return
        self.exit()


class Command_tail(_HeadTail):
    """
    tail command
    """

    name = "tail"

    def selects_nothing(self) -> bool:
        # GNU tail exits at once for the last 0 lines or bytes.
        return self.count == 0 and self.sign != "+"

    def select(self, data: bytes) -> bytes:
        if self.mode == "bytes":
            if self.sign == "+":
                return data[max(self.count - 1, 0) :]
            return data[-self.count :] if self.count else b""
        lines = _split_lines(data)
        if self.sign == "+":
            return b"".join(lines[max(self.count - 1, 0) :])
        return b"".join(lines[-self.count :]) if self.count else b""


commands["/bin/tail"] = Command_tail
commands["/usr/bin/tail"] = Command_tail
commands["tail"] = Command_tail


class Command_head(_HeadTail):
    """
    head command
    """

    name = "head"

    def reads_counted_bytes(self) -> bool:
        # GNU head -c N reads exactly N bytes from a pipe and no more.
        return self.mode == "bytes" and self.sign == ""

    def select(self, data: bytes) -> bytes:
        if self.mode == "bytes":
            if self.sign == "-":
                return data[: max(len(data) - self.count, 0)]
            return data[: self.count]
        lines = _split_lines(data)
        if self.sign == "-":
            return b"".join(lines[: max(len(lines) - self.count, 0)])
        return b"".join(lines[: self.count])


commands["/bin/head"] = Command_head
commands["/usr/bin/head"] = Command_head
commands["head"] = Command_head
