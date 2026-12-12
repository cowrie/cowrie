# SPDX-FileCopyrightText: 2009-2011 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
# SPDX-FileCopyrightText: 2026 Abolfazl Ranjbaran
# SPDX-FileCopyrightText: 2022 Free Software Foundation, Inc.
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: GNU grep: basic, extended, fixed and Perl patterns, with the output
# ABOUTME: options (-v -n -o -c -l -L -H -h -b -m -A/-B/-C -r) and messages of grep 3.8.

from __future__ import annotations

import posixpath
from collections import deque
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from cowrie.shell import matching
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}

USAGE = "Usage: grep [OPTION]... PATTERNS [FILE]...\n"
TRY_HELP = "Try 'grep --help' for more information.\n"
STDIN_NAME = "(standard input)"

GREP_HELP = """Usage: grep [OPTION]... PATTERNS [FILE]...
Search for PATTERNS in each FILE.
Example: grep -i 'hello world' menu.h main.c
PATTERNS can contain multiple patterns separated by newlines.

Pattern selection and interpretation:
  -E, --extended-regexp     PATTERNS are extended regular expressions
  -F, --fixed-strings       PATTERNS are strings
  -G, --basic-regexp        PATTERNS are basic regular expressions
  -P, --perl-regexp         PATTERNS are Perl regular expressions
  -e, --regexp=PATTERNS     use PATTERNS for matching
  -f, --file=FILE           take PATTERNS from FILE
  -i, --ignore-case         ignore case distinctions in patterns and data
      --no-ignore-case      do not ignore case distinctions (default)
  -w, --word-regexp         match only whole words
  -x, --line-regexp         match only whole lines
  -z, --null-data           a data line ends in 0 byte, not newline

Miscellaneous:
  -s, --no-messages         suppress error messages
  -v, --invert-match        select non-matching lines
  -V, --version             display version information and exit
      --help                display this help text and exit

Output control:
  -m, --max-count=NUM       stop after NUM selected lines
  -b, --byte-offset         print the byte offset with output lines
  -n, --line-number         print line number with output lines
      --line-buffered       flush output on every line
  -H, --with-filename       print file name with output lines
  -h, --no-filename         suppress the file name prefix on output
      --label=LABEL         use LABEL as the standard input file name prefix
  -o, --only-matching       show only nonempty parts of lines that match
  -q, --quiet, --silent     suppress all normal output
      --binary-files=TYPE   assume that binary files are TYPE;
                            TYPE is 'binary', 'text', or 'without-match'
  -a, --text                equivalent to --binary-files=text
  -I                        equivalent to --binary-files=without-match
  -d, --directories=ACTION  how to handle directories;
                            ACTION is 'read', 'recurse', or 'skip'
  -D, --devices=ACTION      how to handle devices, FIFOs and sockets;
                            ACTION is 'read' or 'skip'
  -r, --recursive           like --directories=recurse
  -R, --dereference-recursive  likewise, but follow all symlinks
      --include=GLOB        search only files that match GLOB (a file pattern)
      --exclude=GLOB        skip files that match GLOB
      --exclude-from=FILE   skip files that match any file pattern from FILE
      --exclude-dir=GLOB    skip directories that match GLOB
  -L, --files-without-match  print only names of FILEs with no selected lines
  -l, --files-with-matches  print only names of FILEs with selected lines
  -c, --count               print only a count of selected lines per FILE
  -T, --initial-tab         make tabs line up (if needed)
  -Z, --null                print 0 byte after FILE name

Context control:
  -B, --before-context=NUM  print NUM lines of leading context
  -A, --after-context=NUM   print NUM lines of trailing context
  -C, --context=NUM         print NUM lines of output context
  -NUM                      same as --context=NUM
      --group-separator=SEP  print SEP on line between matches with context
      --no-group-separator  do not print separator for matches with context
      --color[=WHEN],
      --colour[=WHEN]       use markers to highlight the matching strings;
                            WHEN is 'always', 'never', or 'auto'
  -U, --binary              do not strip CR characters at EOL (MSDOS/Windows)

When FILE is '-', read standard input.  If no FILE is given, read standard
input, but with -r, recursively search the working directory instead.  With
fewer than two FILEs, assume -h.  Exit status is 0 if any line is selected,
1 otherwise; if any error occurs and -q is not given, the exit status is 2.

Report bugs to: bug-grep@gnu.org
GNU grep home page: <https://www.gnu.org/software/grep/>
General help using GNU software: <https://www.gnu.org/gethelp/>
"""

GREP_VERSION = """grep (GNU grep) 3.8
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Mike Haertel and others; see
<https://git.sv.gnu.org/cgit/grep.git/tree/AUTHORS>.

grep -P uses PCRE2 10.42 2022-12-11
"""

# Short options that take an argument, and those that do not.
SHORT_WITH_ARGUMENT = frozenset("ABCDdefm")
SHORT_FLAGS = frozenset("EFGHIPTUVZabchiLlnoqRrsuvwxyz")

# grep's long options in the order of its getopt table (the order matters
# for the list of possibilities of an ambiguous abbreviation): name, whether
# it takes an argument ("no", "required", "optional"), and the option it
# stands for.
LONG_OPTIONS: tuple[tuple[str, str, str], ...] = (
    ("basic-regexp", "no", "G"),
    ("extended-regexp", "no", "E"),
    ("fixed-regexp", "no", "F"),
    ("fixed-strings", "no", "F"),
    ("perl-regexp", "no", "P"),
    ("after-context", "required", "A"),
    ("before-context", "required", "B"),
    ("binary-files", "required", "binary-files"),
    ("byte-offset", "no", "b"),
    ("context", "required", "C"),
    ("color", "optional", "color"),
    ("colour", "optional", "color"),
    ("count", "no", "c"),
    ("devices", "required", "D"),
    ("directories", "required", "d"),
    ("dereference-recursive", "no", "R"),
    ("exclude", "required", "exclude"),
    ("exclude-from", "required", "exclude-from"),
    ("exclude-dir", "required", "exclude-dir"),
    ("file", "required", "f"),
    ("files-with-matches", "no", "l"),
    ("files-without-match", "no", "L"),
    ("group-separator", "required", "group-separator"),
    ("help", "no", "help"),
    ("include", "required", "include"),
    ("ignore-case", "no", "i"),
    ("no-ignore-case", "no", "no-ignore-case"),
    ("initial-tab", "no", "T"),
    ("label", "required", "label"),
    ("line-buffered", "no", "line-buffered"),
    ("line-number", "no", "n"),
    ("line-regexp", "no", "x"),
    ("max-count", "required", "m"),
    ("no-filename", "no", "h"),
    ("no-group-separator", "no", "no-group-separator"),
    ("no-messages", "no", "s"),
    ("null", "no", "Z"),
    ("null-data", "no", "z"),
    ("only-matching", "no", "o"),
    ("quiet", "no", "q"),
    ("recursive", "no", "r"),
    ("regexp", "required", "e"),
    ("invert-match", "no", "v"),
    ("silent", "no", "q"),
    ("text", "no", "a"),
    ("binary", "no", "U"),
    ("unix-byte-offsets", "no", "u"),
    ("version", "no", "V"),
    ("with-filename", "no", "H"),
    ("word-regexp", "no", "w"),
)

POSIX_CLASSES = frozenset(
    "alpha digit alnum upper lower space blank punct print graph cntrl xdigit".split()
)
# Escapes GNU regex gives a meaning to; any other escaped character stands
# for itself (`\d` matches "d", not a digit).
REGEX_ESCAPES = {
    "w": r"\w",
    "W": r"\W",
    "s": r"\s",
    "S": r"\S",
    "b": r"\b",
    "B": r"\B",
    "<": r"\b(?=\w)",
    ">": r"\b(?<=\w)",
    "`": r"\A",
    "'": r"\Z",
}
WORD = "A-Za-z0-9_"


def parse_options(args: list[str]) -> tuple[list[tuple[str, str]], list[str], str]:
    """Parse grep's command line the way getopt_long does: in order,
    permuting operands to the end, with unambiguous abbreviations of long
    options and ``-NUM`` for ``--context=NUM``. Returns the options as
    (option, argument) pairs, the operands, and the message for a bad option
    (empty when there is none)."""
    options: list[tuple[str, str]] = []
    operands: list[str] = []
    while args:
        arg = args.pop(0)
        if arg == "--":
            operands.extend(args)
            break
        if arg.startswith("--"):
            name, has_value, value = arg[2:].partition("=")
            exact = [entry for entry in LONG_OPTIONS if entry[0] == name]
            matches = exact or [
                entry for entry in LONG_OPTIONS if entry[0].startswith(name)
            ]
            if not matches:
                return options, operands, f"unrecognized option '{arg}'"
            if len({entry[2] for entry in matches}) > 1:
                choices = " ".join(f"'--{entry[0]}'" for entry in matches)
                return (
                    options,
                    operands,
                    f"option '--{name}' is ambiguous; possibilities: {choices}",
                )
            long_name, takes, option = matches[0]
            if takes == "no" and has_value:
                return (
                    options,
                    operands,
                    f"option '--{long_name}' doesn't allow an argument",
                )
            if takes == "required" and not has_value:
                if not args:
                    return (
                        options,
                        operands,
                        f"option '--{long_name}' requires an argument",
                    )
                value = args.pop(0)
            options.append((option, value))
        elif arg.startswith("-") and len(arg) > 1:
            if arg[1:].isdigit():
                options.append(("C", arg[1:]))
                continue
            position = 1
            while position < len(arg):
                letter = arg[position]
                if letter in SHORT_WITH_ARGUMENT:
                    value = arg[position + 1 :]
                    if not value:
                        if not args:
                            return (
                                options,
                                operands,
                                f"option requires an argument -- '{letter}'",
                            )
                        value = args.pop(0)
                    options.append((letter, value))
                    break
                if letter not in SHORT_FLAGS:
                    return options, operands, f"invalid option -- '{letter}'"
                options.append((letter, ""))
                position += 1
        else:
            operands.append(arg)
    return options, operands, ""


@dataclass
class Translation:
    """A grep pattern turned into a pattern for the regex module, with the
    warnings grep prints for it, or the error grep rejects it with."""

    regex: str = ""
    warnings: list[str] = field(default_factory=list)
    error: str = ""


def translate(pattern: str, extended: bool) -> Translation:
    """Translate a POSIX basic (``extended`` False) or extended regular
    expression, with GNU's extensions, into the syntax of the regex module,
    and validate it the way GNU grep does."""
    result = Translation()
    out: list[str] = []
    length = len(pattern)
    depth = 0
    closed_groups = 0
    at_start = True
    i = 0
    while i < length:
        char = pattern[i]
        i += 1
        if char == "\\":
            if i >= length:
                result.error = "Trailing backslash"
                return result
            char = pattern[i]
            i += 1
            if not extended and char == "(":
                out.append("(")
                depth += 1
                at_start = True
            elif not extended and char == ")":
                if depth == 0:
                    result.error = "Unmatched ) or \\)"
                    return result
                out.append(")")
                depth -= 1
                closed_groups += 1
                at_start = False
            elif not extended and char == "|":
                out.append("|")
                at_start = True
            elif not extended and char == "{":
                end = pattern.find("\\}", i)
                if end == -1:
                    result.error = "Unmatched \\{"
                    return result
                interval = _interval(pattern[i:end])
                if interval is None:
                    result.error = "Invalid content of \\{\\}"
                    return result
                if at_start:
                    result.error = "Invalid preceding regular expression"
                    return result
                out.append(interval)
                i = end + 2
            elif not extended and char in "+?" and not at_start:
                out.append(char)
            elif char.isdigit() and char != "0":
                if int(char) > closed_groups:
                    result.error = "Invalid back reference"
                    return result
                out.append("\\" + char)
                at_start = False
            else:
                out.append(REGEX_ESCAPES.get(char, _literal(char)))
                at_start = False
        elif char == "[":
            bracket, i, error = _bracket(pattern, i)
            if error:
                result.error = error
                return result
            out.append(bracket)
            at_start = False
        elif char == ".":
            out.append(".")
            at_start = False
        elif char == "^":
            if extended or at_start:
                out.append("^")
            else:
                out.append(r"\^")
                at_start = False
        elif char == "$":
            rest = pattern[i:]
            if extended or not rest or rest.startswith(("\\)", "\\|")):
                out.append("$")
            else:
                out.append(r"\$")
            at_start = False
        elif char == "*":
            if at_start:
                if extended:
                    result.warnings.append("* at start of expression")
                else:
                    out.append(r"\*")
                    at_start = False
            else:
                out.append("*")
        elif extended and char in "+?":
            if at_start:
                result.warnings.append(f"{char} at start of expression")
            else:
                out.append(char)
        elif extended and char == "{":
            end = pattern.find("}", i)
            interval = _interval(pattern[i:end]) if end != -1 else None
            if end == -1 or not _looks_like_interval(pattern[i:end]):
                out.append(r"\{")
                at_start = False
            elif interval is None:
                result.error = "Invalid content of \\{\\}"
                return result
            else:
                if at_start:
                    result.warnings.append("{...} at start of expression")
                else:
                    out.append(interval)
                i = end + 1
        elif extended and char == "(":
            out.append("(")
            depth += 1
            at_start = True
        elif extended and char == ")" and depth:
            out.append(")")
            depth -= 1
            closed_groups += 1
            at_start = False
        elif extended and char == "|":
            out.append("|")
            at_start = True
        else:
            out.append(_literal(char))
            at_start = False
    if depth:
        result.error = "Unmatched ( or \\("
        return result
    result.regex = "".join(out)
    return result


def _literal(char: str) -> str:
    return "\\" + char if not char.isalnum() and char != "_" else char


def _looks_like_interval(text: str) -> bool:
    """Whether the text between ERE braces is an interval at all (digits
    and at most one comma); anything else leaves the brace literal."""
    digits = text.replace(",", "", 1)
    return text.count(",") <= 1 and (digits.isdigit() or text == ",")


def _interval(text: str) -> str | None:
    """``{m}``, ``{m,}``, ``{,n}`` or ``{m,n}`` for the regex module, or None
    when the content is not a valid interval."""
    low, comma, high = text.partition(",")
    if not (low.isdigit() or (comma and not low)) or (high and not high.isdigit()):
        return None
    if low and high and int(low) > int(high):
        return None
    return "{" + text + "}"


def _bracket(pattern: str, start: int) -> tuple[str, int, str]:
    """Translate the bracket expression whose ``[`` is just before
    ``start``. Returns the translation, the index after it, and an error."""
    length = len(pattern)
    i = start
    negate = i < length and pattern[i] == "^"
    if negate:
        i += 1
    if i >= length:
        return "", i, "Invalid regular expression"
    unmatched = "Unmatched [, [^, [:, [., or [="
    if pattern[i] == ":":
        end = pattern.find("]", i)
        if end != -1 and end > i + 1 and pattern[end - 1] == ":":
            name = pattern[i + 1 : end - 1]
            return "", i, f"character class syntax is [[:{name}:]], not [:{name}:]"
    items: list[str] = []
    first = True
    while True:
        if i >= length:
            return "", i, unmatched
        char = pattern[i]
        if char == "]" and not first:
            i += 1
            break
        first = False
        if char == "[" and i + 1 < length and pattern[i + 1] in ":.=":
            kind = pattern[i + 1]
            end = pattern.find(kind + "]", i + 2)
            if end == -1:
                return "", i, unmatched
            name = pattern[i + 2 : end]
            if kind == ":":
                if name not in POSIX_CLASSES:
                    return "", i, "Invalid character class name"
                items.append(f"[:{name}:]")
            else:
                items.append("".join(_set_member(c) for c in name))
            i = end + 2
            continue
        if i + 2 < length and pattern[i + 1] == "-" and pattern[i + 2] != "]":
            low, high = char, pattern[i + 2]
            if ord(low) > ord(high):
                return "", i, "Invalid range end"
            items.append(f"{_set_member(low)}-{_set_member(high)}")
            i += 3
            continue
        items.append(_set_member(char))
        i += 1
    return "[" + ("^" if negate else "") + "".join(items) + "]", i, ""


def _set_member(char: str) -> str:
    return "\\" + char if char in "\\[]^-&~|" else char


class Search:
    """The search of one input (a file or standard input), fed one line at
    a time so that live standard input and whole files share the logic."""

    def __init__(self, grep: Command_grep, name: str, show_name: bool) -> None:
        self.grep = grep
        self.name = name
        self.show_name = show_name
        self.lineno = 0
        self.offset = 0
        self.selected = 0
        self.last_printed = 0
        self.after_left = 0
        self.before: deque[tuple[int, int, bytes]] = deque(maxlen=grep.before or None)
        self.binary = False
        # No more lines are selected (-m reached); trailing context may
        # still be printed.
        self.stopping = False
        self.done = False

    def feed(self, line: bytes) -> None:
        if self.done:
            return
        grep = self.grep
        self.lineno += 1
        line_offset = self.offset
        self.offset += len(line) + 1
        if b"\0" in line and grep.binary_files != "text":
            self.binary = True
        if self.stopping:
            if self.after_left > 0 and grep.prints_lines():
                self.print_line(self.lineno, line_offset, line, "-")
                self.after_left -= 1
            if self.after_left <= 0:
                self.done = True
            return
        if not grep.selects(line):
            if self.after_left > 0 and grep.prints_lines() and not self.binary:
                self.print_line(self.lineno, line_offset, line, "-")
                self.after_left -= 1
            elif grep.before:
                self.before.append((self.lineno, line_offset, line))
            return
        if self.binary and grep.binary_files == "without-match":
            self.done = True
            return
        self.selected += 1
        grep.matched = True
        if grep.quiet:
            grep.stop = True
            self.done = True
            return
        if grep.list_files:
            self.done = True
            return
        if grep.prints_lines():
            if self.binary:
                grep.errorWrite(f"grep: {self.name}: binary file matches\n")
                self.done = True
                return
            self.print_group_start(self.lineno)
            for number, offset, text in self.before:
                self.print_line(number, offset, text, "-")
            self.before.clear()
            if grep.only_matching:
                self.print_matches(self.lineno, line_offset, line)
            else:
                self.print_line(self.lineno, line_offset, line, ":")
            self.after_left = grep.after
        if grep.max_count is not None and self.selected >= grep.max_count:
            self.stopping = True
            self.done = self.after_left <= 0 or not grep.prints_lines()

    def print_group_start(self, lineno: int) -> None:
        """Print the group separator before lines that do not follow the
        last line printed, when context lines are shown."""
        grep = self.grep
        first = lineno - len(self.before)
        if (
            grep.context
            and grep.group_separator is not None
            and grep.printed_any
            and (self.last_printed == 0 or first > self.last_printed + 1)
        ):
            grep.writeBytes(grep.group_separator + grep.newline)

    def prefix(self, lineno: int, offset: int, sep: str) -> bytes:
        grep = self.grep
        parts = b""
        if self.show_name:
            parts += self.name.encode("utf-8", "surrogateescape")
            parts += b"\0" if grep.null else sep.encode()
        if grep.line_number:
            parts += f"{lineno}{sep}".encode()
        if grep.byte_offset:
            parts += f"{offset}{sep}".encode()
        return parts

    def print_line(self, lineno: int, offset: int, line: bytes, sep: str) -> None:
        self.grep.writeBytes(
            self.prefix(lineno, offset, sep) + line + self.grep.newline
        )
        self.grep.printed_any = True
        self.last_printed = lineno

    def print_matches(self, lineno: int, offset: int, line: bytes) -> None:
        if self.grep.invert:
            # -o prints the matching parts of selected lines, and the lines
            # -v selects have none.
            return
        for start, end in self.grep.match_spans(line):
            self.grep.writeBytes(
                self.prefix(lineno, offset + start, ":")
                + line[start:end]
                + self.grep.newline
            )
        self.grep.printed_any = True
        self.last_printed = lineno

    def finish(self) -> None:
        grep = self.grep
        if grep.quiet:
            return
        name = self.name.encode("utf-8", "surrogateescape")
        if grep.count_only and not grep.list_files:
            if self.show_name:
                grep.writeBytes(name + (b"\0" if grep.null else b":"))
            grep.writeBytes(f"{self.selected}\n".encode())
        if grep.list_files == "with" and self.selected:
            grep.writeBytes(name + (b"\0" if grep.null else b"\n"))
        if grep.list_files == "without" and not self.selected:
            grep.writeBytes(name + (b"\0" if grep.null else b"\n"))


class Command_grep(HoneyPotCommand):
    """``grep [OPTION]... PATTERNS [FILE]...``, after GNU grep 3.8.

    Scripts lean on grep's exact behaviour: ``ps aux | grep miner | grep -v
    grep``, ``grep -c processor /proc/cpuinfo``, ``grep -qw`` tests. Basic
    regular expressions are the default, as in grep: ``|``, ``+``, ``?``,
    ``(`` and ``{`` are literal unless escaped. ``egrep`` is ``grep -E`` and
    ``fgrep`` is ``grep -F``.
    """

    consumes_stdin = True
    default_matcher = "G"
    # The search of live standard input, while grep reads it.
    stdin_search: Search | None = None

    def start(self) -> None:
        self.budget = matching.MatchBudget()
        self.matched = False
        # A file could not be read: grep then exits 2, unless -q and a match.
        self.errored = False
        # -q saw a match: grep exits at once.
        self.stop = False
        self.printed_any = False
        self.stdin_search: Search | None = None
        if not self.configure():
            return
        operands = self.operands
        if not operands and self.directories == "recurse":
            self.search_tree(".", "", top=True)
            self.exit(self._status())
            return
        if not operands:
            operands = ["-"]
        self.show_names = self.with_filename
        if self.show_names is None:
            self.show_names = len(operands) > 1
        for operand in operands:
            if self.stop:
                break
            if operand == "-":
                if self.input_data is None and len(operands) == 1:
                    # Live standard input: lines arrive through lineReceived.
                    self.stdin_search = Search(self, self.label, bool(self.show_names))
                    return
                self.search_data(
                    self.input_data or b"", self.label, bool(self.show_names)
                )
                self.input_data = None
            else:
                self.search_tree(operand, operand, top=True)
        self.exit(self._status())

    def configure(self) -> bool:
        """Parse the command line and compile the patterns. Prints the
        error and exits when grep would; returns whether to search."""
        options, operands, error = parse_options(list(self.args))
        if error:
            self.errorWrite(f"grep: {error}\n{USAGE}{TRY_HELP}")
            self.exit(2)
            return False
        given = {option for option, _ in options}
        if "V" in given:
            self.write(GREP_VERSION)
            self.exit(0)
            return False
        if "help" in given:
            self.write(GREP_HELP)
            self.exit(0)
            return False

        matchers = [option for option, _ in options if option in "EFGP"]
        if len(set(matchers)) > 1:
            self.errorWrite("grep: conflicting matchers specified\n")
            self.exit(2)
            return False
        self.matcher = matchers[-1] if matchers else self.default_matcher

        self.invert = self.ignore_case = self.word = self.line_regexp = False
        self.count_only = self.quiet = self.no_messages = self.only_matching = False
        self.line_number = self.byte_offset = self.null = False
        self.list_files: str | None = None
        self.with_filename: bool | None = None
        self.max_count: int | None = None
        self.before = self.after = 0
        self.context = False
        self.binary_files = "binary"
        self.directories = "read"
        self.follow_links = False
        self.label = STDIN_NAME
        self.newline = b"\n"
        self.group_separator: bytes | None = b"--"
        patterns: list[str] = []
        pattern_given = False
        flags = {
            "v": "invert",
            "i": "ignore_case",
            "y": "ignore_case",
            "w": "word",
            "x": "line_regexp",
            "c": "count_only",
            "q": "quiet",
            "s": "no_messages",
            "o": "only_matching",
            "n": "line_number",
            "b": "byte_offset",
            "Z": "null",
        }
        for option, value in options:
            if option in flags:
                setattr(self, flags[option], True)
            elif option == "no-ignore-case":
                self.ignore_case = False
            elif option == "e":
                patterns.extend(value.split("\n"))
                pattern_given = True
            elif option == "f":
                contents = self.read_pattern_file(value)
                if contents is None:
                    return False
                patterns.extend(contents)
                pattern_given = True
            elif option == "l":
                self.list_files = "with"
            elif option == "L":
                self.list_files = "without"
            elif option == "H":
                self.with_filename = True
            elif option == "h":
                self.with_filename = False
            elif option == "m":
                try:
                    self.max_count = int(value)
                except ValueError:
                    self.max_count = -1
                if self.max_count < 0:
                    self.errorWrite("grep: invalid max count\n")
                    self.exit(2)
                    return False
            elif option in "ABC":
                if not value.isdigit():
                    self.errorWrite(f"grep: {value}: invalid context length argument\n")
                    self.exit(2)
                    return False
                if option in "AC":
                    self.after = int(value)
                if option in "BC":
                    self.before = int(value)
                self.context = self.after > 0 or self.before > 0
            elif option == "a":
                self.binary_files = "text"
            elif option == "I":
                self.binary_files = "without-match"
            elif option == "binary-files":
                self.binary_files = value
            elif option in ("r", "R"):
                self.directories = "recurse"
                self.follow_links = option == "R"
            elif option == "d":
                self.directories = value
            elif option == "z":
                self.newline = b"\0"
            elif option == "label":
                self.label = value
            elif option == "group-separator":
                self.group_separator = value.encode()
            elif option == "no-group-separator":
                self.group_separator = None
        if not pattern_given:
            if not operands:
                self.errorWrite(USAGE + TRY_HELP)
                self.exit(2)
                return False
            patterns = operands.pop(0).split("\n")
        self.operands = operands
        if self.max_count == 0:
            # grep -m0 reads nothing and selects nothing.
            self.exit(1)
            return False
        return self.compile_patterns(patterns)

    def read_pattern_file(self, name: str) -> list[str] | None:
        try:
            contents: bytes = self.fs.file_contents(
                self.fs.resolve_path(name, self.cwd)
            )
        except Exception:
            self.errorWrite(f"grep: {name}: No such file or directory\n")
            self.exit(2)
            return None
        text = contents.decode("utf-8", "surrogateescape")
        if text.endswith("\n"):
            text = text[:-1]
        return text.split("\n") if text else []

    def compile_patterns(self, patterns: list[str]) -> bool:
        """Compile every pattern up front, so a malformed one is reported
        once rather than per file or per line of standard input."""
        self.patterns: list[matching.Pattern[bytes]] = []
        regex_flags = matching.IGNORECASE if self.ignore_case else 0
        for pattern in patterns:
            if self.matcher == "F":
                source = matching.escape(pattern)
            elif self.matcher == "P":
                source = pattern
            else:
                translation = translate(pattern, extended=self.matcher == "E")
                if translation.error:
                    self.errorWrite(f"grep: {translation.error}\n")
                    self.exit(2)
                    return False
                for warning in translation.warnings:
                    self.errorWrite(f"grep: warning: {warning}\n")
                source = translation.regex
            if self.line_regexp:
                source = f"^(?:{source})$"
            elif self.word:
                source = f"(?<![{WORD}])(?:{source})(?![{WORD}])"
            try:
                self.patterns.append(
                    self.budget.compile(
                        source.encode("utf-8", "surrogateescape"), regex_flags
                    )
                )
            except matching.error:
                self.errorWrite("grep: Invalid regular expression\n")
                self.exit(2)
                return False
        return True

    def selects(self, line: bytes) -> bool:
        matched = any(pattern.search(line) for pattern in self.patterns)
        return matched != self.invert

    def match_spans(self, line: bytes) -> list[tuple[int, int]]:
        """The non-empty matches of all patterns in the line, left to
        right without overlap, the longest first where several start at
        the same place."""
        found = sorted(
            (match.start(), -match.end())
            for pattern in self.patterns
            for match in pattern.finditer(line)
            if match.end() > match.start()
        )
        spans: list[tuple[int, int]] = []
        position = 0
        for start, negative_end in found:
            if start >= position:
                spans.append((start, -negative_end))
                position = -negative_end
        return spans

    def prints_lines(self) -> bool:
        return not (self.quiet or self.count_only or self.list_files)

    def search_data(self, data: bytes, name: str, show_name: bool) -> None:
        search = Search(self, name, show_name)
        lines = data.split(self.newline)
        if not data or data.endswith(self.newline):
            # The final newline ends the last line; it does not start a new
            # one. Empty input has no lines at all.
            lines.pop()
        if b"\0" in data and self.binary_files != "text" and self.newline == b"\n":
            search.binary = True
        for line in lines:
            search.feed(line)
            if search.done:
                break
        search.finish()

    def search_tree(self, path: str, display: str, top: bool) -> None:
        """Search the file ``path`` names (``display`` is how to name it),
        or, with -r, every file under the directory."""
        resolved = self.fs.resolve_path(path, self.cwd)
        if not self.fs.exists(resolved):
            self.report(f"grep: {display or path}: No such file or directory\n")
            return
        if self.fs.isdir(resolved):
            if self.directories == "skip":
                return
            if self.directories != "recurse":
                self.report(f"grep: {display or path}: Is a directory\n")
                return
            for child in sorted(self.fs.listdir(resolved)):
                if self.stop:
                    return
                child_path = posixpath.join(resolved, child)
                if not self.follow_links and self.fs.islink(child_path):
                    continue
                child_display = posixpath.join(display, child) if display else child
                self.search_tree(child_path, child_display, top=False)
            return
        try:
            contents: bytes = self.fs.file_contents(resolved)
        except Exception:
            self.report(f"grep: {display or path}: No such file or directory\n")
            return
        show_name = self.with_filename
        if show_name is None:
            show_name = len(self.operands) > 1 or not top
        self.search_data(contents, display or path, show_name)

    def report(self, message: str) -> None:
        self.errored = True
        if not self.no_messages:
            self.errorWrite(message)

    def _status(self) -> int:
        """grep's exit status: 0 on a match, 1 on none, 2 if a file could not
        be read -- except that with -q any match is success."""
        if self.matched and self.quiet:
            return 0
        if self.errored:
            return 2
        return 0 if self.matched else 1

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="grep",
            input=line,
        )
        search = self.stdin_search
        if search is None:
            return
        data = line.encode("utf8")
        lines = data.split(self.newline)
        if data.endswith(self.newline):
            lines.pop()
        for each in lines:
            search.feed(each)
        if search.done:
            # grep stops reading once the answer is known: -q or -l has its
            # match, -m its count.
            search.finish()
            self.stdin_search = None
            self.exit(self._status())

    def eofReceived(self) -> None:
        search = self.stdin_search
        if search is not None:
            # Live exec-channel stdin (e.g. `grep foo < file` over an ssh
            # exec) was streamed to the stdin log rather than arriving via
            # lineReceived, so search it now.
            data = self.stdin_log_contents()
            if data:
                lines = data.split(self.newline)
                if data.endswith(self.newline):
                    lines.pop()
                for line in lines:
                    search.feed(line)
                    if search.done:
                        break
            search.finish()
            self.stdin_search = None
        self.exit(self._status())


class Command_egrep(Command_grep):
    default_matcher = "E"


class Command_fgrep(Command_grep):
    default_matcher = "F"


commands["/bin/grep"] = Command_grep
commands["grep"] = Command_grep
commands["/bin/egrep"] = Command_egrep
commands["egrep"] = Command_egrep
commands["/bin/fgrep"] = Command_fgrep
commands["fgrep"] = Command_fgrep
