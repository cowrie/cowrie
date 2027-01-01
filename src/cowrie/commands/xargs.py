# SPDX-FileCopyrightText: 2026 RLalithSeeker
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The xargs command: builds command lines from standard input and runs
# ABOUTME: them one after the other, as GNU findutils 4.9 does.

from __future__ import annotations

import getopt
from collections import deque

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound
from cowrie.shell.pipe import PipeProtocol

commands = {}

# How long one command line can get before xargs starts another.
MAX_COMMAND_LENGTH = 128 * 1024

# The options that decide how the input is split into command lines, and what
# xargs calls them when a later one overrides an earlier one.
EXCLUSIVE = {
    "max_lines": ("--max-lines", "-L"),
    "max_args": ("--max-args", "--max-args/-n"),
    "replace": ("--replace", "--replace/-I/-i"),
}

BLANKS = " \t\n\v\f\r"
ESCAPES = {
    "a": "\a",
    "b": "\b",
    "f": "\f",
    "n": "\n",
    "r": "\r",
    "t": "\t",
    "v": "\v",
    "\\": "\\",
    "0": "\0",
}

XARGS_HELP = """Usage: xargs [OPTION]... COMMAND [INITIAL-ARGS]...
Run COMMAND with arguments INITIAL-ARGS and more arguments read from input.

Mandatory and optional arguments to long options are also
mandatory or optional for the corresponding short option.
  -0, --null                   items are separated by a null, not whitespace;
                                 disables quote and backslash processing and
                                 logical EOF processing
  -a, --arg-file=FILE          read arguments from FILE, not standard input
  -d, --delimiter=CHARACTER    items in input stream are separated by CHARACTER,
                                 not by whitespace; disables quote and backslash
                                 processing and logical EOF processing
  -E END                       set logical EOF string; if END occurs as a line
                                 of input, the rest of the input is ignored
                                 (ignored if -0 or -d was specified)
  -e, --eof[=END]              equivalent to -E END if END is specified;
                                 otherwise, there is no end-of-file string
  -I R                         same as --replace=R
  -i, --replace[=R]            replace R in INITIAL-ARGS with names read
                                 from standard input, split at newlines;
                                 if R is unspecified, assume {}
  -L, --max-lines=MAX-LINES    use at most MAX-LINES non-blank input lines per
                                 command line
  -l[MAX-LINES]                similar to -L but defaults to at most one non-
                                 blank input line if MAX-LINES is not specified
  -n, --max-args=MAX-ARGS      use at most MAX-ARGS arguments per command line
  -o, --open-tty               Reopen stdin as /dev/tty in the child process
                                 before executing the command; useful to run an
                                 interactive application.
  -P, --max-procs=MAX-PROCS    run at most MAX-PROCS processes at a time
  -p, --interactive            prompt before running commands
      --process-slot-var=VAR   set environment variable VAR in child processes
  -r, --no-run-if-empty        if there are no arguments, then do not run COMMAND;
                                 if this option is not given, COMMAND will be
                                 run at least once
  -s, --max-chars=MAX-CHARS    limit length of command line to MAX-CHARS
      --show-limits            show limits on command-line length
  -t, --verbose                print commands before executing them
  -x, --exit                   exit if the size (see -s) is exceeded
      --help                   display this help and exit
      --version                output version information and exit

Please see also the documentation at https://www.gnu.org/software/findutils/.
You can report (and track progress on fixing) bugs in the "xargs"
program via the GNU findutils bug-reporting page at
https://savannah.gnu.org/bugs/?group=findutils or, if
you have no web access, by sending email to <bug-findutils@gnu.org>.
"""

XARGS_VERSION = """xargs (GNU findutils) 4.9.0
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Mike Rendell, David MacKenzie, and James Youngman.
"""


class QuoteError(ValueError):
    """The input has a quote that is not closed on its line."""


def split_items(text: str) -> list[list[str]]:
    """The items on each line that has any: separated by blanks, which quotes
    and a backslash protect. A line that ends in a blank continues on the next
    line that has items."""
    lines: list[list[str]] = [[]]
    item: list[str] | None = None
    quote = previous = ""
    # Whether the line that is read now, and not one it continues, has items.
    has_items = False
    chars = iter(text)
    for char in chars:
        last, previous = previous, char
        if quote:
            if char == quote:
                quote = ""
            elif char == "\n":
                raise QuoteError("double" if quote == '"' else "single")
            else:
                assert item is not None
                item.append(char)
        elif char in BLANKS:
            if item is not None:
                lines[-1].append("".join(item))
                item = None
            if char == "\n":
                if has_items and last not in (" ", "\t"):
                    lines.append([])
                has_items = False
        else:
            has_items = True
            if item is None:
                item = []
            if char in "'\"":
                quote = char
            else:
                if char == "\\":
                    previous = char = next(chars, "")
                item.append(char)
    if quote:
        raise QuoteError("double" if quote == '"' else "single")
    if item is not None:
        lines[-1].append("".join(item))
    return [line for line in lines if line]


class Command_xargs(HoneyPotCommand):
    consumes_stdin = True
    # Set by the command that xargs started, when it ends.
    last_exit_code = 0

    def __init__(self, protocol, *args):
        super().__init__(protocol, *args)
        self.typed = bytearray()
        self.delimiter: str | None = None
        self.replace: str | None = None
        self.max_args = 0
        self.max_lines = 0
        self.no_run_if_empty = False
        self.verbose = False
        self.command: list[str] = []
        self.queue: deque[list[str]] = deque()
        self.input_read = False
        self.running = False
        self.child_exited = False

    def usage_error(self, message: str) -> None:
        self.errorWrite(f"xargs: {message}\n")
        self.errorWrite("Try 'xargs --help' for more information.\n")
        self.exit(1)

    def start(self) -> None:
        try:
            optlist, self.command = getopt.getopt(
                self.args,
                "0a:d:I:L:n:P:rtx",
                [
                    "null",
                    "arg-file=",
                    "delimiter=",
                    "max-lines=",
                    "max-args=",
                    "max-procs=",
                    "no-run-if-empty",
                    "verbose",
                    "exit",
                    "help",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            long = err.msg.startswith("option --")
            if err.msg.endswith("requires argument"):
                self.usage_error(
                    f"option '--{err.opt}' requires an argument"
                    if long
                    else f"option requires an argument -- '{err.opt}'"
                )
            elif err.msg.endswith("must not have an argument"):
                self.usage_error(f"option '--{err.opt}' doesn't allow an argument")
            elif long:
                self.usage_error(f"unrecognized option '--{err.opt}'")
            else:
                self.usage_error(f"invalid option -- '{err.opt}'")
            return

        arg_file = "-"
        for opt, value in optlist:
            if opt == "--help":
                self.write(XARGS_HELP)
                self.exit()
                return
            if opt == "--version":
                self.write(XARGS_VERSION)
                self.exit()
                return
            if opt in ("-0", "--null"):
                self.delimiter = "\0"
            elif opt in ("-a", "--arg-file"):
                arg_file = value
            elif opt in ("-d", "--delimiter"):
                if len(value) == 2 and value[0] == "\\" and value[1] in ESCAPES:
                    value = ESCAPES[value[1]]
                if len(value) != 1:
                    self.errorWrite(
                        f"xargs: Invalid input delimiter specification {value}:"
                        " the delimiter must be either a single character or an"
                        " escape sequence starting with \\.\n"
                    )
                    self.exit(1)
                    return
                self.delimiter = value
            elif opt in ("-r", "--no-run-if-empty"):
                self.no_run_if_empty = True
            elif opt in ("-t", "--verbose"):
                self.verbose = True
            elif opt == "-I":
                self.select("replace", value)
            elif opt in ("-n", "--max-args", "-L", "--max-lines", "-P", "--max-procs"):
                number = self.number(opt, value)
                if number is None:
                    return
                if opt in ("-L", "--max-lines"):
                    self.select("max_lines", number)
                # GNU xargs lets "-n 1" follow -I, which has one item per line anyway.
                elif opt in ("-n", "--max-args") and not (self.replace and number == 1):
                    self.select("max_args", number)
        self.command = self.command or ["echo"]

        if arg_file != "-":
            path = self.fs.resolve_path(arg_file, self.cwd)
            try:
                self.read_items(self.fs.file_contents(path))
            except FileNotFound:
                self.errorWrite(
                    f"xargs: Cannot open input file '{arg_file}':"
                    " No such file or directory\n"
                )
                self.exit(1)
            except IsADirectoryError:
                self.errorWrite("xargs: read error: Is a directory\n")
                self.exit(1)
        elif self.input_data is not None:
            self.read_items(self.input_data)

    def select(self, name: str, value: int | str) -> None:
        """Set one of the options that decide how the input is split, of which
        the last one counts."""
        for other, (option, _name) in EXCLUSIVE.items():
            if other != name and getattr(self, other):
                self.errorWrite(
                    f"xargs: warning: options {option} and {EXCLUSIVE[name][1]} are"
                    f" mutually exclusive, ignoring previous {option} value\n"
                )
                setattr(self, other, None if other == "replace" else 0)
        setattr(self, name, value)

    def number(self, opt: str, value: str) -> int | None:
        """The value of an option that takes a number, or None after the error."""
        letter = {"--max-args": "n", "--max-lines": "L", "--max-procs": "P"}.get(
            opt, opt[1:]
        )
        minimum = 0 if letter == "P" else 1
        try:
            number = int(value)
        except ValueError:
            self.usage_error(f'invalid number "{value}" for -{letter} option')
            return None
        if number < minimum:
            self.usage_error(
                f"value {value} for -{letter} option should be >= {minimum}"
            )
            return None
        return number

    def read_items(self, data: bytes) -> None:
        """Turn the input into the command lines to run, and run them."""
        self.input_read = True
        text = data.decode("utf-8", "replace")
        problem = None
        if self.delimiter is not None:
            items = text.split(self.delimiter)
            if not items[-1]:
                items.pop()
            lines = [[item] for item in items]
        elif self.replace is not None:
            lines = [
                [line.lstrip(BLANKS)] for line in text.split("\n") if line.strip(BLANKS)
            ]
        else:
            try:
                lines = split_items(text)
            except QuoteError as err:
                lines = []
                problem = (
                    f"xargs: unmatched {err} quote; by default quotes are special"
                    " to xargs unless you use the -0 option\n"
                )
        if problem:
            self.errorWrite(problem)
            self.exit(1)
            return
        self.queue.extend(self.command_lines(lines))
        self.run_queue()

    def command_lines(self, lines: list[list[str]]) -> list[list[str]]:
        if self.replace is not None:
            return [
                [self.command[0]]
                + [arg.replace(self.replace, line[0]) for arg in self.command[1:]]
                for line in lines
            ]
        if self.max_lines:
            step = self.max_lines
            return [
                self.command + [item for line in lines[i : i + step] for item in line]
                for i in range(0, len(lines), step)
            ] or self.empty_run()

        result: list[list[str]] = []
        base = sum(len(arg) + 1 for arg in self.command)
        length = count = 0
        for item in (item for line in lines for item in line):
            if (
                not result
                or count == self.max_args > 0
                or length + len(item) + 1 > MAX_COMMAND_LENGTH
            ):
                result.append(list(self.command))
                length, count = base, 0
            result[-1].append(item)
            length += len(item) + 1
            count += 1
        return result or self.empty_run()

    def empty_run(self) -> list[list[str]]:
        return [] if self.no_run_if_empty else [list(self.command)]

    def run_queue(self) -> None:
        """Run the command lines in turn. A command that does not finish at
        once pauses this until resume()."""
        if self.running:
            return
        self.running = True
        while self.queue and not self.exited:
            argv = self.queue.popleft()
            if self.verbose:
                self.errorWrite(" ".join(argv) + "\n")
            cmdclass = self.protocol.getCommand(
                argv[0], self.environ.get("PATH", "").split(":"), self.cwd
            )
            if not cmdclass:
                self.errorWrite(f"xargs: {argv[0]}: No such file or directory\n")
                self.exit(127)
                return
            pp = PipeProtocol(
                self.protocol,
                cmdclass,
                argv[1:],
                b"",
                self.pp.targets,
                cwd=self.cwd,
                user=self.user,
            )
            pp.stdin_from_pipe = True
            pp.argv0 = argv[0]
            self.child_exited = False
            self.protocol.call_command(pp, cmdclass, *argv[1:])
            if not self.child_exited:
                self.running = False
                return
        self.running = False
        if not self.exited:
            self.exit()

    def resume(self) -> None:
        """The command that xargs started has ended."""
        self.child_exited = True
        status = self.last_exit_code
        if status == 130:
            # CTRL-C at the terminal ends xargs as well as its command.
            self.exit(130)
        elif status == 255:
            self.errorWrite(
                f"xargs: {self.command[0]}: exited with status 255; aborting\n"
            )
            self.exit(124)
        else:
            if status:
                self.exit_code = 123
            self.run_queue()

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="xargs",
            input=line,
        )
        self.typed += line.encode("utf8") + b"\n"

    def eofReceived(self) -> None:
        if self.exited or self.input_read:
            return
        live = self.stdin_log_contents()
        self.read_items(live if live is not None else bytes(self.typed))


commands["/usr/bin/xargs"] = Command_xargs
commands["xargs"] = Command_xargs
