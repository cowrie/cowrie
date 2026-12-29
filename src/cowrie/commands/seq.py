# SPDX-FileCopyrightText: 2026 Jose Alberto Delgado Cruz
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The seq command: prints a sequence of numbers, as seq of GNU
# ABOUTME: coreutils 9.1 does, with -f, -s and -w.

"""
seq, as GNU coreutils 9.1 (Debian 12) has it. Scripts use it to drive loops
(``for i in $(seq 1 10)``), so a missing seq breaks the rest of the script.

Fixed-point operands are computed with :mod:`decimal`, as each value is
FIRST + n * INCREMENT, so ``seq 0 0.1 1`` does not drift. The output is
capped at ``MAX_NUMBERS`` numbers: a honeypot need not print the billion
lines of ``seq 1000000000``.
"""

from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation
from typing import NoReturn

from cowrie.shell.command import HoneyPotCommand

commands: dict[str, type[HoneyPotCommand]] = {}

MAX_NUMBERS = 100_000

TRY_HELP = "Try 'seq --help' for more information.\n"

HELP = """Usage: seq [OPTION]... LAST
  or:  seq [OPTION]... FIRST LAST
  or:  seq [OPTION]... FIRST INCREMENT LAST
Print numbers from FIRST to LAST, in steps of INCREMENT.

Mandatory arguments to long options are mandatory for short options too.
  -f, --format=FORMAT      use printf style floating-point FORMAT
  -s, --separator=STRING   use STRING to separate numbers (default: \\n)
  -w, --equal-width        equalize width by padding with leading zeroes
      --help     display this help and exit
      --version  output version information and exit

If FIRST or INCREMENT is omitted, it defaults to 1.  That is, an
omitted INCREMENT defaults to 1 even when LAST is smaller than FIRST.
The sequence of numbers ends when the sum of the current number and
INCREMENT would become greater than LAST.
FIRST, INCREMENT, and LAST are interpreted as floating point values.
INCREMENT is usually positive if FIRST is smaller than LAST, and
INCREMENT is usually negative if FIRST is greater than LAST.
INCREMENT must not be 0; none of FIRST, INCREMENT and LAST may be NaN.
FORMAT must be suitable for printing one argument of type 'double';
it defaults to %.PRECf if FIRST, INCREMENT, and LAST are all fixed point
decimal numbers with maximum precision PREC, and to %g otherwise.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/seq>
or available locally via: info '(coreutils) seq invocation'
"""

VERSION = """seq (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Ulrich Drepper.
"""

# A plain decimal number: what seq prints with a fixed precision.
FIXED = re.compile(r"[+-]?(\d+\.?\d*|\.\d+)")
# Shape of an operand that seq accepts: float() alone also takes "1_0", non-ASCII digits and padding.
OPERAND = re.compile(
    r"[+-]?((\d+\.?\d*|\.\d+)([eE][+-]?\d+)?|inf(inity)?|nan)",
    re.ASCII | re.IGNORECASE,
)
# One printf conversion for a double, with its flags, width and precision.
DIRECTIVE = re.compile(r"%[-+ #0']*\d*(\.\d*)?[aAeEfFgG]")

LONG_OPTIONS = {
    "format": "f",
    "separator": "s",
    "equal-width": "w",
    "help": "help",
    "version": "version",
}


class UsageError(Exception):
    pass


def _usage(message: str) -> NoReturn:
    raise UsageError(message)


def _is_number(arg: str) -> bool:
    if not OPERAND.fullmatch(arg):
        return False
    try:
        float(arg)
    except ValueError:
        return False
    return True


def _precision(arg: str) -> int:
    """Digits after the decimal point of a fixed-point operand."""
    _, dot, fraction = arg.partition(".")
    return len(fraction) if dot else 0


class Command_seq(HoneyPotCommand):
    """
    seq [-f FORMAT] [-s STRING] [-w] [FIRST [INCREMENT]] LAST
    """

    def call(self) -> None:
        try:
            options, operands = self._parse(list(self.args))
        except UsageError as err:
            self.errorWrite(f"seq: {err}\n{TRY_HELP}")
            self.exit_code = 1
            return
        if "help" in options:
            self.write(HELP)
            return
        if "version" in options:
            self.write(VERSION)
            return

        if not operands:
            self._usage_error("missing operand")
            return
        if len(operands) > 3:
            self._usage_error(f"extra operand '{operands[3]}'")
            return
        for operand in operands:
            if not _is_number(operand) or operand.strip().lower() in (
                "nan",
                "+nan",
                "-nan",
            ):
                self._usage_error(f"invalid floating point argument: '{operand}'")
                return

        if len(operands) == 1:
            first, step, last = "1", "1", operands[0]
        elif len(operands) == 2:
            first, step, last = operands[0], "1", operands[1]
        else:
            first, step, last = operands
        if float(step) == 0:
            self._usage_error(f"invalid Zero increment value: '{step}'")
            return

        fmt = options.get("f")
        equal_width = "w" in options
        if fmt is not None:
            if equal_width:
                self._usage_error(
                    "format string may not be specified when printing equal "
                    "width strings"
                )
                return
            problem = self._check_format(fmt)
            if problem:
                self.errorWrite(f"seq: {problem}\n")
                self.exit_code = 1
                return

        numbers = self._numbers(first, step, last, fmt, equal_width)
        if numbers:
            separator = options.get("s", "\n")
            self.write(separator.join(numbers) + "\n")

    def _parse(self, args: list[str]) -> tuple[dict[str, str], list[str]]:
        """Split the options from the operands. As GNU seq does, an argument
        that reads as a negative number is an operand, not an option."""
        options: dict[str, str] = {}
        operands: list[str] = []
        while args:
            arg = args.pop(0)
            if arg == "--":
                operands.extend(args)
                break
            if not arg.startswith("-") or arg == "-" or _is_number(arg):
                operands.append(arg)
                continue
            if arg.startswith("--"):
                name, eq, value = arg[2:].partition("=")
                matches = [o for o in LONG_OPTIONS if o.startswith(name)]
                if name in LONG_OPTIONS:
                    matches = [name]
                if not matches:
                    _usage(f"unrecognized option '{arg}'")
                if len(matches) > 1:
                    _usage(f"option '{arg}' is ambiguous")
                key = LONG_OPTIONS[matches[0]]
                if key in ("f", "s"):
                    if not eq:
                        if not args:
                            _usage(f"option '--{matches[0]}' requires an argument")
                        value = args.pop(0)
                    options[key] = value
                elif eq:
                    _usage(f"option '--{matches[0]}' doesn't allow an argument")
                else:
                    options[key] = ""
                continue
            letters = arg[1:]
            while letters:
                letter, letters = letters[0], letters[1:]
                if letter == "w":
                    options["w"] = ""
                elif letter in ("f", "s"):
                    if not letters:
                        if not args:
                            _usage(f"option requires an argument -- '{letter}'")
                        letters = args.pop(0)
                    options[letter] = letters
                    letters = ""
                else:
                    _usage(f"invalid option -- '{letter}'")
        return options, operands

    @staticmethod
    def _check_format(fmt: str) -> str | None:
        """GNU's complaint about a FORMAT, or None if it takes one double."""
        rest = fmt.replace("%%", "")
        found = 0
        start = rest.find("%")
        while start != -1:
            match = DIRECTIVE.match(rest, start)
            if match is None:
                bad = re.match(r"%[-+ #0']*\d*(\.\d*)?(.?)", rest[start:])
                letter = bad.group(2) if bad else ""
                return f"format '{fmt}' has unknown %{letter} directive"
            found += 1
            if found > 1:
                return f"format '{fmt}' has too many % directives"
            start = rest.find("%", match.end())
        if not found:
            return f"format '{fmt}' has no % directive"
        return None

    def _numbers(
        self, first: str, step: str, last: str, fmt: str | None, equal_width: bool
    ) -> list[str]:
        fixed = all(FIXED.fullmatch(arg.strip()) for arg in (first, step, last))
        start, inc, end = (
            Decimal(float(first)),
            Decimal(float(step)),
            Decimal(float(last)),
        )
        if fixed:
            try:
                start, inc, end = Decimal(first), Decimal(step), Decimal(last)
            except InvalidOperation:
                fixed = False

        values: list[Decimal] = []
        n = 0
        while len(values) < MAX_NUMBERS:
            value = start + n * inc
            if (inc > 0 and value > end) or (inc < 0 and value < end):
                break
            values.append(value)
            n += 1

        if fmt is not None:
            return [self._printf(fmt, float(v)) for v in values]
        if not fixed:
            return [self._printf("%g", float(v)) for v in values]
        prec = max(_precision(first.strip()), _precision(step.strip()))
        texts = [f"{v:.{prec}f}" for v in values]
        if equal_width and texts:
            width = max(len(f"{start:.{prec}f}"), len(f"{end:.{prec}f}"))
            texts = [self._pad(t, width) for t in texts]
        return texts

    @staticmethod
    def _pad(text: str, width: int) -> str:
        """Pad with zeros after the sign, as %0Nf does."""
        sign = "-" if text.startswith("-") else ""
        digits = text[len(sign) :]
        return sign + digits.rjust(width - len(sign), "0")

    @staticmethod
    def _printf(fmt: str, value: float) -> str:
        # Python's % has no ' (thousands) flag or %a; drop the flag and fall
        # back to a hex float for %a.
        def convert(match: re.Match[str]) -> str:
            spec = match.group(0).replace("'", "")
            if spec[-1] in "aA":
                text = value.hex()
                return text.upper() if spec[-1] == "A" else text
            return spec % value

        parts = fmt.split("%%")
        return "%".join(DIRECTIVE.sub(convert, part) for part in parts)

    def _usage_error(self, message: str) -> None:
        self.errorWrite(f"seq: {message}\n{TRY_HELP}")
        self.exit_code = 1


commands["/usr/bin/seq"] = Command_seq
commands["seq"] = Command_seq
