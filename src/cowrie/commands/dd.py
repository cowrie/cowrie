# SPDX-FileCopyrightText: 2017-2023 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
dd commands
"""

from __future__ import annotations

import random
import re
from fractions import Fraction

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands = {}


class Command_dd(HoneyPotCommand):
    """
    dd command
    """

    consumes_stdin = True

    ddargs: dict[str, str]

    def start(self) -> None:
        self.ddargs = {}
        self.copied = 0
        self.block = 512

        if self.args and self.args[0] != ">":
            for arg in self.args:
                operand, _, value = arg.partition("=")
                if "=" not in arg or operand not in ("if", "bs", "of", "count"):
                    self.errorWrite(
                        f"dd: unrecognized operand '{arg}'\n"
                        "Try 'dd --help' for more information.\n"
                    )
                    self._finish(success=False)
                    return
                self.ddargs[operand] = value

        block = 512
        if "bs" in self.ddargs:
            block = parse_size(self.ddargs["bs"])
            if block <= 0:
                self.errorWrite(f"dd: invalid number: '{self.ddargs['bs']}'\n")
                self._finish(success=False)
                return
        self.block = block

        c = -1
        if "count" in self.ddargs:
            try:
                c = int(self.ddargs["count"])
            except ValueError:
                c = -1
            if c < 0:
                self.errorWrite(f"dd: invalid number: '{self.ddargs['count']}'\n")
                self._finish(success=False)
                return

        if "if" in self.ddargs:
            iname = self.ddargs["if"]
            pname = self.fs.resolve_path(iname, self.cwd)
            if self.fs.isdir(pname):
                # GNU dd opens a directory and fails at the first read, so the
                # statistics of a transfer of nothing follow the message.
                self.errorWrite(f"dd: error reading '{iname}': Is a directory\n")
                self._write_statistics()
                self._finish(success=False)
                return
            try:
                data = self.fs.file_contents(pname)
            except FileNotFound:
                self.errorWrite(
                    f"dd: failed to open '{iname}': No such file or directory\n"
                )
                self._finish(success=False)
                return
            self._write_limited(data, block, c)
            self._finish(success=True)
            return

        if self.input_data is not None:
            self._write_limited(self.input_data, block, c)
            self._finish(success=True)

    def _write_limited(self, data: bytes, block: int, count: int) -> None:
        if count >= 0:
            data = data[: block * count]
        if data:
            self.writeBytes(data)
        self.copied = len(data)

    def _write_statistics(self) -> None:
        """The three lines GNU dd ends with: whole and partial blocks read and
        written, then the bytes, the time they took and the rate.

        Real dd writes them to stderr, not stdout, so they do not pollute a
        command substitution that captures stdout. Nothing is measured here:
        the time is a made-up one of a copy in memory, a few microseconds plus
        what the bytes would take, so that two calls do not print the same.
        """
        records = f"{self.copied // self.block}+{int(self.copied % self.block > 0)}"
        seconds = round(
            random.uniform(9e-6, 2.5e-5) + self.copied / random.uniform(1.5e9, 3e9), 9
        )
        self.errorWrite(f"{records} records in\n{records} records out\n")
        self.errorWrite(
            f"{self.copied} bytes{abbreviated(self.copied)} copied, "
            f"{seconds:g} s, {rate(self.copied, seconds)}\n"
        )

    def _finish(self, success: bool = True) -> None:
        if success:
            self._write_statistics()
            self.exit(0)
        else:
            self.exit(1)

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.session.input",
            "INPUT (%(realm)s): %(input)s",
            realm="dd",
            input=line,
        )

    def eofReceived(self) -> None:
        self._finish()


SI_UNITS = ("kB", "MB", "GB", "TB", "PB", "EB")
IEC_UNITS = ("KiB", "MiB", "GiB", "TiB", "PiB", "EiB")


def scaled(count: int, base: int, units: tuple[str, ...]) -> str:
    """``count`` in the largest unit it fills, as GNU dd rounds it: one decimal
    below ten, a whole number from ten on, half to even ("5.0 kB", "118 MiB")."""
    power = 0
    while power < len(units) and count >= base ** (power + 1):
        power += 1
    value = Fraction(count, base**power)
    tenths = round(value * 10)
    if tenths < 100:
        return f"{tenths // 10}.{tenths % 10} {units[power - 1]}"
    whole = round(value)
    if whole == base and power < len(units):
        return f"1.0 {units[power]}"
    return f"{whole} {units[power - 1]}"


def abbreviated(count: int) -> str:
    """What GNU dd puts in brackets after the bytes: nothing below 1000, the
    decimal unit from 1000 on, the binary one too from 1024 on."""
    if count < 1000:
        return ""
    if count < 1024:
        return f" ({scaled(count, 1000, SI_UNITS)})"
    return f" ({scaled(count, 1000, SI_UNITS)}, {scaled(count, 1024, IEC_UNITS)})"


def rate(count: int, seconds: float) -> str:
    """Bytes per second as GNU dd prints them: never below kB/s, one decimal
    while the number stays within four characters ("0.0 kB/s", "19.7 MB/s",
    "915 kB/s")."""
    speed = count / seconds
    power = 1
    while power < len(SI_UNITS) and speed >= 1000 ** (power + 1):
        power += 1
    value = speed / 1000**power
    text = f"{value:.1f}"
    if len(text) > 4:
        text = f"{value:.0f}"
    return f"{text} {SI_UNITS[power - 1]}/s"


def parse_size(param: str) -> int:
    """
    Parse dd arguments that indicate block sizes
    Return 0 in case of illegal input
    """
    pattern = r"^(\d+)(c|w|b|kB|K|MB|M|xM|GB|G|T|TB|P|PB|E|EB|Z|ZB|Y|YB)?$"
    z = re.search(pattern, param)
    if not z:
        return 0
    digits = int(z.group(1))
    letters = z.group(2)

    if not letters:
        multiplier = 1
    elif letters == "c":
        multiplier = 1
    elif letters == "w":
        multiplier = 2
    elif letters == "b":
        multiplier = 512
    elif letters == "kB":
        multiplier = 1000
    elif letters == "K":
        multiplier = 1024
    elif letters == "MB":
        multiplier = 1000 * 1000
    elif letters == "M" or letters == "xM":
        multiplier = 1024 * 1024
    elif letters == "GB":
        multiplier = 1000 * 1000 * 1000
    elif letters == "G":
        multiplier = 1024 * 1024 * 1024
    else:
        multiplier = 1

    return digits * multiplier


commands["/bin/dd"] = Command_dd
commands["dd"] = Command_dd
