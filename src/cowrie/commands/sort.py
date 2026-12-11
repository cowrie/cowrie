# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The sort command: orders the lines of files or stdin as GNU sort
# ABOUTME: does in the C locale, with the common options and simple keys.

"""
sort command
"""

from __future__ import annotations

import functools
import getopt
import math
import posixpath
import re
from dataclasses import dataclass
from decimal import Decimal
from typing import TYPE_CHECKING, Any

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

SORT_HELP = """Usage: sort [OPTION]... [FILE]...
  or:  sort [OPTION]... --files0-from=F
Write sorted concatenation of all FILE(s) to standard output.

With no FILE, or when FILE is -, read standard input.

Mandatory arguments to long options are mandatory for short options too.
Ordering options:

  -b, --ignore-leading-blanks  ignore leading blanks
  -d, --dictionary-order      consider only blanks and alphanumeric characters
  -f, --ignore-case           fold lower case to upper case characters
  -g, --general-numeric-sort  compare according to general numerical value
  -i, --ignore-nonprinting    consider only printable characters
  -M, --month-sort            compare (unknown) < 'JAN' < ... < 'DEC'
  -h, --human-numeric-sort    compare human readable numbers (e.g., 2K 1G)
  -n, --numeric-sort          compare according to string numerical value
  -R, --random-sort           shuffle, but group identical keys.  See shuf(1)
      --random-source=FILE    get random bytes from FILE
  -r, --reverse               reverse the result of comparisons
      --sort=WORD             sort according to WORD:
                                general-numeric -g, human-numeric -h, month -M,
                                numeric -n, random -R, version -V
  -V, --version-sort          natural sort of (version) numbers within text

Other options:

      --batch-size=NMERGE   merge at most NMERGE inputs at once;
                            for more use temp files
  -c, --check, --check=diagnose-first  check for sorted input; do not sort
  -C, --check=quiet, --check=silent  like -c, but do not report first bad line
      --compress-program=PROG  compress temporaries with PROG;
                              decompress them with PROG -d
      --debug               annotate the part of the line used to sort,
                              and warn about questionable usage to stderr
      --files0-from=F       read input from the files specified by
                            NUL-terminated names in file F;
                            If F is - then read names from standard input
  -k, --key=KEYDEF          sort via a key; KEYDEF gives location and type
  -m, --merge               merge already sorted files; do not sort
  -o, --output=FILE         write result to FILE instead of standard output
  -s, --stable              stabilize sort by disabling last-resort comparison
  -S, --buffer-size=SIZE    use SIZE for main memory buffer
  -t, --field-separator=SEP  use SEP instead of non-blank to blank transition
  -T, --temporary-directory=DIR  use DIR for temporaries, not $TMPDIR or /tmp;
                              multiple options specify multiple directories
      --parallel=N          change the number of sorts run concurrently to N
  -u, --unique              with -c, check for strict ordering;
                              without -c, output only the first of an equal run
  -z, --zero-terminated     line delimiter is NUL, not newline
      --help        display this help and exit
      --version     output version information and exit

KEYDEF is F[.C][OPTS][,F[.C][OPTS]] for start and stop position, where F is a
field number and C a character position in the field; both are origin 1, and
the stop position defaults to the line's end.  If neither -t nor -b is in
effect, characters in a field are counted from the beginning of the preceding
whitespace.  OPTS is one or more single-letter ordering options [bdfgiMhnRrV],
which override global ordering options for that key.  If no key is given, use
the entire line as the key.  Use --debug to diagnose incorrect key usage.

SIZE may be followed by the following multiplicative suffixes:
% 1% of memory, b 1, K 1024 (default), and so on for M, G, T, P, E, Z, Y.

*** WARNING ***
The locale specified by the environment affects sort order.
Set LC_ALL=C to get the traditional sort order that uses
native byte values.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/sort>
or available locally via: info '(coreutils) sort invocation'
"""

SORT_VERSION = """sort (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Mike Haertel and Paul Eggert.
"""

SHORT_OPTIONS = "bCcdfghik:Mmno:RrsS:T:t:uVy:z"
LONG_OPTIONS = [
    "batch-size=",
    "buffer-size=",
    "check",
    "compress-program=",
    "dictionary-order",
    "field-separator=",
    "general-numeric-sort",
    "help",
    "human-numeric-sort",
    "ignore-case",
    "ignore-leading-blanks",
    "ignore-nonprinting",
    "key=",
    "numeric-sort",
    "output=",
    "parallel=",
    "reverse",
    "stable",
    "temporary-directory=",
    "unique",
    "version",
    "version-sort",
]
LONG_TO_SHORT = {
    "--check": "-c",
    "--field-separator": "-t",
    "--general-numeric-sort": "-g",
    "--human-numeric-sort": "-h",
    "--ignore-case": "-f",
    "--ignore-leading-blanks": "-b",
    "--key": "-k",
    "--numeric-sort": "-n",
    "--output": "-o",
    "--reverse": "-r",
    "--stable": "-s",
    "--unique": "-u",
    "--version-sort": "-V",
}
# The texts --help and --version print.
INFO_TEXTS = {"--help": SORT_HELP, "--version": SORT_VERSION}
# The options that add their letter to the global ordering.
ORDERING_OPTIONS = ("-b", "-f", "-g", "-h", "-n", "-r", "-V")

BLANKS = b" \t"
NUMBER = re.compile(rb"-?\d*(?:\.\d*)?")
# The numbers of -g: hexadecimal, else decimal with an optional exponent.
HEX_NUMBER = re.compile(rb"[+-]?0[xX][\da-fA-F]+")
DECIMAL_NUMBER = re.compile(rb"[+-]?(?:\d+\.?\d*|\.\d+)(?:[eE][+-]?\d+)?")
DIGITS = re.compile(rb"(\d+)")
POSITION = re.compile(r"(\d+)(?:\.(\d+))?([a-zA-Z]*)", re.ASCII)
# The suffixes of -h in rising order; no suffix sorts before every one.
# They are upper case, except that k stands for K.
HUMAN_SUFFIXES = b"KMGTPEZY"


@dataclass
class Key:
    """One ``-k`` key, or the whole line when there is none: where it starts
    and ends (field and character, origin 1; an end field of 0 is the end of
    the line) and how it is compared."""

    start_field: int = 1
    start_char: int = 1
    end_field: int = 0
    end_char: int = 0
    ordering: str = ""
    skip_start_blanks: bool = False
    skip_end_blanks: bool = False

    def set_ordering(self, letters: str, global_ordering: str) -> None:
        """Take the ordering letters of the key itself, b among them, or
        else the global ones; a global -b then skips the blanks at both
        ends."""
        if letters:
            self.ordering = letters.replace("b", "")
            return
        self.ordering = global_ordering.replace("b", "")
        if "b" in global_ordering:
            self.skip_start_blanks = self.skip_end_blanks = True


def count(digits: str) -> int:
    """A field or character count. Only the first 18 digits that matter are
    read: such a count is already past the end of every line."""
    return int(digits.lstrip("0")[:18] or "0")


def parse_key(spec: str, global_ordering: str) -> Key | str:
    """Read ``F[.C][OPTS][,F[.C][OPTS]]``. A key without ordering letters of
    its own takes the global ones. For a specification sort rejects, the
    result is its message."""
    key = Key()
    start, _, end = spec.partition(",")
    match = POSITION.fullmatch(start)
    if match is None:
        return f"invalid number at field start: invalid count at start of '{spec}'"
    key.start_field = count(match.group(1))
    if key.start_field == 0:
        return f"field number is zero: invalid field specification '{spec}'"
    key.start_char = count(match.group(2) or "1") or 1
    letters = match.group(3)
    key.skip_start_blanks = "b" in letters
    if end:
        match = POSITION.fullmatch(end)
        if match is None:
            return f"invalid number after ',': invalid count at start of '{end}'"
        key.end_field = count(match.group(1))
        if key.end_field == 0:
            return f"field number is zero: invalid field specification '{spec}'"
        key.end_char = count(match.group(2) or "0")
        key.skip_end_blanks = "b" in match.group(3)
        letters += match.group(3)
    key.set_ordering(letters, global_ordering)
    return key


def skip_blanks(line: bytes, pos: int) -> int:
    """The position of the first byte at or after ``pos`` that is no blank."""
    while pos < len(line) and line[pos] in BLANKS:
        pos += 1
    return pos


def option_error(err: getopt.GetoptError) -> str:
    """The message of GNU sort for an option getopt rejects."""
    if err.opt and len(err.opt) > 1:
        return f"unrecognized option '--{err.opt}'"
    if "requires argument" in err.msg:
        return f"option requires an argument -- '{err.opt}'"
    return f"invalid option -- '{err.opt}'"


class Command_sort(HoneyPotCommand):
    """
    sort [OPTION]... [FILE]...

    Lines are compared as bytes, the order of the C locale. Emulated are
    the orderings -b, -f, -g, -h, -n, -r and -V, keys (-k, with -t), -u, -s
    and -c. -o creates the file with the size of the result, without its
    content. The other options of GNU sort are accepted and change nothing.
    """

    consumes_stdin = True

    def start(self) -> None:
        self.lines: list[bytes] = []
        self.keys: list[Key] = []
        self.separator: bytes | None = None
        self.ordering = ""
        self.unique = False
        self.stable = False
        self.check = False
        self.report_disorder = True
        self.outfile: str | None = None

        try:
            optlist, self.files = getopt.gnu_getopt(
                self.args, SHORT_OPTIONS, LONG_OPTIONS
            )
        except getopt.GetoptError as err:
            self.fail(f"{option_error(err)}\nTry 'sort --help' for more information.")
            return
        if not self.apply_options(optlist) or not self.read_files():
            return

        reads_stdin = not self.files or "-" in self.files
        if not reads_stdin:
            self.finish()
        elif self.input_data is not None:
            if not self.files:
                self.add(self.input_data)
            self.finish()
        # Otherwise stdin is the terminal or a live channel: lines arrive
        # through lineReceived until eofReceived.

    def apply_options(self, optlist: list[tuple[str, str]]) -> bool:
        """Take the options in the order given, then the keys. False when
        sort has already ended: --help, --version or a rejected value."""
        key_specs: list[str] = []
        for option, value in optlist:
            option = LONG_TO_SHORT.get(option, option)
            if option in INFO_TEXTS:
                self.write(INFO_TEXTS[option])
                self.exit()
                return False
            if option == "-k":
                key_specs.append(value)
            elif not self.set_option(option, value):
                return False

        for spec in key_specs:
            key = parse_key(spec, self.ordering)
            if isinstance(key, str):
                self.fail(key)
                return False
            self.keys.append(key)
        return True

    def set_option(self, option: str, value: str) -> bool:
        """Take one option other than -k; False for a rejected -t."""
        if option in ORDERING_OPTIONS:
            self.ordering += option[1]
        elif option == "-u":
            self.unique = True
        elif option == "-s":
            self.stable = True
        elif option in ("-c", "-C"):
            self.check = True
            self.report_disorder = option == "-c"
        elif option == "-o":
            self.outfile = value
        elif option == "-t":
            return self.set_separator(value)
        return True

    def set_separator(self, value: str) -> bool:
        """-t: one character, or \\0 for NUL; False when sort rejects it."""
        separator = value.encode()
        if separator == b"\\0":
            separator = b"\0"
        if len(separator) != 1:
            self.fail(
                "empty tab" if not separator else f"multi-character tab '{value}'"
            )
            return False
        self.separator = separator
        return True

    def read_files(self) -> bool:
        """Take the lines of every file named, and of stdin for a "-" when it
        is a pipe. False when a file cannot be read."""
        for name in self.files:
            if name == "-":
                self.add(self.input_data or b"")
                continue
            path = self.fs.resolve_path(name, self.cwd)
            if self.fs.isdir(path):
                self.fail(f"read failed: {name}: Is a directory")
                return False
            try:
                self.add(self.fs.file_contents(path))
            except FileNotFound:
                self.fail(f"cannot read: {name}: No such file or directory")
                return False
        return True

    def fail(self, message: str) -> None:
        self.errorWrite(f"sort: {message}\n")
        self.exit(2)

    def add(self, data: bytes) -> None:
        """Take the lines of one input; the last need not end in a newline."""
        lines = data.split(b"\n")
        if not lines[-1]:
            lines.pop()
        self.lines.extend(lines)

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.session.input",
            "INPUT (%(realm)s): %(input)s",
            realm="sort",
            input=line,
        )
        self.lines.append(line.rstrip("\n").encode("utf-8"))

    def eofReceived(self) -> None:
        if self.exited:
            return
        data = self.stdin_log_contents() if self.input_data is None else None
        if data is not None:
            self.lines = []
            self.add(data)
        self.finish()

    # -- comparing -----------------------------------------------------------

    def field_bounds(self, line: bytes) -> list[tuple[int, int]]:
        """Where each field of ``line`` starts and ends. Without -t a field
        begins with the blanks in front of it."""
        if self.separator is not None:
            bounds = []
            start = 0
            for part in line.split(self.separator):
                bounds.append((start, start + len(part)))
                start += len(part) + 1
            return bounds
        bounds = []
        pos = 0
        while pos < len(line):
            start = pos
            while pos < len(line) and line[pos] in BLANKS:
                pos += 1
            while pos < len(line) and line[pos] not in BLANKS:
                pos += 1
            bounds.append((start, pos))
        return bounds

    def extract(self, line: bytes, key: Key) -> bytes:
        """The part of ``line`` a key covers."""
        bounds = self.field_bounds(line)
        if key.start_field > len(bounds):
            return b""
        start = bounds[key.start_field - 1][0]
        if key.skip_start_blanks:
            start = skip_blanks(line, start)
        start = min(start + key.start_char - 1, len(line))

        if key.end_field == 0 or key.end_field > len(bounds):
            end = len(line)
        else:
            field_start, field_end = bounds[key.end_field - 1]
            if key.end_char == 0:
                end = field_end
            else:
                if key.skip_end_blanks:
                    field_start = skip_blanks(line, field_start)
                end = min(field_start + key.end_char, len(line))
        return line[start:end] if end > start else b""

    @staticmethod
    def number(text: bytes) -> Decimal:
        """The number a text starts with, as -n reads it; 0 without one."""
        match = NUMBER.match(text.lstrip(BLANKS))
        digits = match.group(0) if match else b""
        if not any(c in digits for c in b"0123456789"):
            return Decimal(0)
        return Decimal(digits.decode("ascii"))

    @classmethod
    def human(cls, text: bytes) -> tuple[int, int, Decimal]:
        """The sort key of -h: sign, size suffix, then the number itself."""
        text = text.lstrip(BLANKS)
        value = cls.number(text)
        match = NUMBER.match(text)
        rest = text[match.end() :] if match else text
        suffix = rest[:1].replace(b"k", b"K")
        order = HUMAN_SUFFIXES.find(suffix) + 1 if suffix else 0
        if value == 0:
            return (0, 0, value)
        sign = -1 if value < 0 else 1
        return (sign, sign * order, value)

    @staticmethod
    def general(text: bytes) -> tuple[int, float]:
        """The sort key of -g: a text that starts with no number sorts
        before every number."""
        text = text.lstrip(BLANKS)
        match = HEX_NUMBER.match(text) or DECIMAL_NUMBER.match(text)
        if match is None:
            return (0, 0.0)
        digits = match.group(0).decode("ascii")
        if "x" in digits.lower():
            try:
                return (1, float(int(digits, 16)))
            except OverflowError:
                # Too large for a float: infinite, as a large decimal is.
                return (1, -math.inf if digits.startswith("-") else math.inf)
        return (1, float(digits))

    @staticmethod
    def version(text: bytes) -> list[tuple[int, int, bytes]]:
        """The sort key of -V: runs of digits compare as numbers, which
        without its leading zeros means the longer run is the larger."""
        return [
            (1, len(part.lstrip(b"0")), part.lstrip(b"0"))
            if index % 2
            else (0, 0, part)
            for index, part in enumerate(DIGITS.split(text))
        ]

    def compare_key(self, a: bytes, b: bytes, key: Key) -> int:
        left, right = self.extract(a, key), self.extract(b, key)
        result: int
        if "n" in key.ordering:
            x, y = self.number(left), self.number(right)
            result = (x > y) - (x < y)
        elif "g" in key.ordering:
            g, k = self.general(left), self.general(right)
            result = (g > k) - (g < k)
        elif "V" in key.ordering:
            v, w = self.version(left), self.version(right)
            result = (v > w) - (v < w)
        elif "h" in key.ordering:
            p, q = self.human(left), self.human(right)
            result = (p > q) - (p < q)
        else:
            if key.skip_start_blanks and not self.keys:
                left, right = left.lstrip(BLANKS), right.lstrip(BLANKS)
            if "f" in key.ordering:
                left, right = left.upper(), right.upper()
            result = (left > right) - (left < right)
        return -result if "r" in key.ordering else result

    def compare(self, a: bytes, b: bytes, *, last_resort: bool = True) -> int:
        """Compare two lines by the keys, then, unless the sort is stable or
        unique, as whole lines."""
        if self.keys:
            keys = self.keys
        else:
            keys = [
                Key(
                    ordering=self.ordering.replace("b", ""),
                    skip_start_blanks="b" in self.ordering,
                )
            ]
        for key in keys:
            result = self.compare_key(a, b, key)
            if result:
                return result
        if not last_resort or self.stable or self.unique:
            return 0
        result = (a > b) - (a < b)
        return -result if "r" in self.ordering else result

    # -- output --------------------------------------------------------------

    def finish(self) -> None:
        if self.check:
            self.check_order()
            return
        lines = sorted(self.lines, key=functools.cmp_to_key(self.compare))
        if self.unique:
            kept: list[bytes] = []
            for line in lines:
                if not kept or self.compare(kept[-1], line, last_resort=False):
                    kept.append(line)
            lines = kept
        output = b"".join(line + b"\n" for line in lines)
        if self.outfile is None:
            self.writeBytes(output)
        elif not self.write_file(self.outfile, len(output)):
            return
        self.exit()

    def check_order(self) -> None:
        """-c: report the first line that is out of order; -C only exits
        with 1 for it."""
        name = self.files[0] if self.files else "-"
        for number, (before, line) in enumerate(
            zip(self.lines, self.lines[1:], strict=False), start=2
        ):
            result = self.compare(before, line)
            if result > 0 or (self.unique and result == 0):
                if self.report_disorder:
                    shown = line.decode("utf-8", errors="replace")
                    self.errorWrite(f"sort: {name}:{number}: disorder: {shown}\n")
                self.exit(1)
                return
        self.exit()

    def write_file(self, name: str, size: int) -> bool:
        """-o: create the output file with the size of the result."""
        path = self.fs.resolve_path(name, self.cwd)
        folder = posixpath.dirname(path)
        if self.fs.isdir(path) or not self.fs.isdir(folder):
            reason = (
                "Is a directory" if self.fs.isdir(path) else "No such file or directory"
            )
            self.fail(f"open failed: {name}: {reason}")
            return False
        self.fs.mkfile(path, self.user["uid"], self.user["gid"], size, 0o644)
        self.fs.update_size(path, size)
        return True


commands["/usr/bin/sort"] = Command_sort
commands["/bin/sort"] = Command_sort
commands["sort"] = Command_sort
