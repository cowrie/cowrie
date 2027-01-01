# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Emulates the GNU cut command for the honeypot shell.
# ABOUTME: Supports fields (-f), characters (-c/-b), custom delimiters (-d) and -s.

from __future__ import annotations

import getopt
import re

from cowrie.shell.command import HoneyPotCommand

commands = {}


class InvalidList(Exception):
    """A LIST that cut refuses. The text is the message cut prints."""


class Command_cut(HoneyPotCommand):
    """
    cut command
    """

    consumes_stdin = True

    def start(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args,
                "d:f:b:c:s",
                [
                    "help",
                    "version",
                    "delimiter=",
                    "fields=",
                    "bytes=",
                    "characters=",
                    "only-delimited",
                ],
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"cut: invalid option -- '{err.opt}'\n")
            self.errorWrite("Try 'cut --help' for more information.\n")
            self.exit(1)
            return

        delimiter = None
        field_spec = None
        suppress = False
        by_byte = False
        # GNU cut reads its options in order and stops at the first one it
        # refuses: a second list, or a delimiter longer than one character.
        usage_error = None

        for opt, val in optlist:
            if opt == "--help":
                self.help()
                self.exit()
                return
            elif opt == "--version":
                self.write("cut (GNU coreutils) 8.30\n")
                self.exit()
                return
            elif opt in ("-d", "--delimiter"):
                if len(val) > 1:
                    usage_error = "the delimiter must be a single character"
                    break
                delimiter = val
            elif opt in ("-s", "--only-delimited"):
                suppress = True
            elif opt in ("-b", "-c", "-f", "--bytes", "--characters", "--fields"):
                if field_spec is not None:
                    usage_error = "only one list may be specified"
                    break
                field_spec = val
                # -c selects bytes, as -b does: GNU cut 9.1 does not know
                # multi-byte characters.
                by_byte = opt not in ("-f", "--fields")

        if usage_error is None:
            if field_spec is None:
                usage_error = "you must specify a list of bytes, characters, or fields"
            elif by_byte and delimiter is not None:
                usage_error = (
                    "an input delimiter may be specified only when operating on fields"
                )
            elif by_byte and suppress:
                usage_error = (
                    "suppressing non-delimited lines makes sense\n"
                    "\tonly when operating on fields"
                )
        if field_spec is None or usage_error is not None:
            self.errorWrite(f"cut: {usage_error}\n")
            self.errorWrite("Try 'cut --help' for more information.\n")
            self.exit(1)
            return

        # An empty delimiter is the NUL byte.
        self.delimiter = "\t" if delimiter is None else delimiter or "\0"
        self.field_spec = field_spec
        self.suppress = suppress
        self.by_byte = by_byte
        try:
            self.field_indices = self._parse_field_spec(field_spec)
        except InvalidList as err:
            self.errorWrite(f"cut: {err}\n")
            self.errorWrite("Try 'cut --help' for more information.\n")
            self.exit(1)
            return
        except ValueError:
            self.errorWrite(f"cut: invalid field value '{field_spec}'\n")
            self.errorWrite("Try 'cut --help' for more information.\n")
            self.exit(1)
            return

        if args:
            stdin_consumed = False
            for arg in args:
                if arg == "-":
                    if not stdin_consumed and self.input_data is not None:
                        self._process(self.input_data)
                        stdin_consumed = True
                    continue
                pname = self.fs.resolve_path(arg, self.cwd)
                try:
                    contents = self.fs.file_contents(pname)
                    self._process(contents)
                except Exception:
                    self.errorWrite(f"cut: {arg}: No such file or directory\n")
                    self.exit_code = 1
            self.exit()
        elif self.input_data is not None:
            self._process(self.input_data)
            self.exit()
        # else: wait for stdin via lineReceived / CTRL-D

    def _parse_field_spec(self, spec: str) -> list[tuple[int, int | None]]:
        """Parse a field specification like '1,3' or '2-4' or '1,3-' into ranges.

        Returns a list of (start, end) tuples where indices are 0-based.
        end=None means 'to the end of the line'.
        The ranges are in ascending order and do not overlap, so the output
        follows the order of the line and is never longer than the line.
        Raises InvalidList for a LIST that GNU cut refuses.
        """
        if self.by_byte:
            bad_value = "invalid byte/character position"
            bad_range = "invalid byte or character range"
            from_1 = "byte/character positions are numbered from 1"
        else:
            bad_value = "invalid field value"
            bad_range = "invalid field range"
            from_1 = "fields are numbered from 1"
        no_endpoint = "invalid range with no endpoint: -"
        decreasing = "invalid decreasing range"

        # The message quotes the LIST from its first wrong character on.
        rest = spec.lstrip("0123456789-, \t")
        if rest:
            bad_value = f"{bad_value} '{rest}'"
            raise InvalidList(bad_value)

        ranges: list[tuple[int, int | None]] = []
        # A blank separates items as a comma does.
        for part in re.split("[, \t]", spec):
            if part == "-":
                raise InvalidList(no_endpoint)
            if "-" in part:
                start_s, end_s = part.split("-", 1)
                if "-" in end_s:
                    raise InvalidList(bad_range)
                start = int(start_s) - 1 if start_s else 0
                end: int | None = int(end_s) if end_s else None
                if start_s and start < 0:
                    raise InvalidList(from_1)
                if end is not None and end <= start:
                    raise InvalidList(decreasing)
                ranges.append((start, end))
            else:
                # An empty item counts as 0.
                idx = int(part or "0") - 1
                if idx < 0:
                    raise InvalidList(from_1)
                ranges.append((idx, idx + 1))
        ranges.sort(key=lambda r: r[0])
        merged: list[tuple[int, int | None]] = []
        for start, end in ranges:
            if not merged:
                merged.append((start, end))
                continue
            last_start, last_end = merged[-1]
            if last_end is None:
                break
            if start > last_end:
                merged.append((start, end))
            elif end is None or end > last_end:
                merged[-1] = (last_start, end)
        return merged

    def _select_fields(self, fields: list[str]) -> list[str]:
        """Select fields based on the parsed field specification."""
        selected: list[str] = []
        for start, end in self.field_indices:
            if end is None:
                selected.extend(fields[start:])
            else:
                selected.extend(fields[start:end])
        return selected

    def _process(self, data: bytes) -> None:
        lines = data.split(b"\n")
        if lines and lines[-1] == b"":
            lines.pop()
        for line in lines:
            if self.by_byte:
                self.writeBytes(
                    b"".join(line[start:end] for start, end in self.field_indices)
                    + b"\n"
                )
                continue
            line_str = line.decode("utf-8", errors="replace")
            if self.delimiter not in line_str:
                if not self.suppress:
                    self.write(line_str + "\n")
                continue
            fields = line_str.split(self.delimiter)
            selected = self._select_fields(fields)
            self.write(self.delimiter.join(selected) + "\n")

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="cut",
            input=line,
        )
        self._process(line.encode("utf-8"))

    def eofReceived(self) -> None:
        self.exit()

    def help(self) -> None:
        self.write(
            """Usage: cut OPTION... [FILE]...
Print selected parts of lines from each FILE to standard output.

With no FILE, or when FILE is -, read standard input.

Mandatory arguments to long options are mandatory for short options too.
  -b, --bytes=LIST        select only these bytes
  -c, --characters=LIST   select only these characters
  -d, --delimiter=DELIM   use DELIM instead of TAB for field delimiter
  -f, --fields=LIST       select only these fields;  also print any line
                            that contains no delimiter character, unless
                            the -s option is specified
  -s, --only-delimited    do not print lines not containing delimiters
      --help     display this help and exit
      --version  output version information and exit

Use one, and only one of -b, -c or -f.  Each LIST is made up of one
range, or many ranges separated by commas.

Each range is one of:
  N     N'th byte, character or field, counted from 1
  N-    from N'th byte, character or field, to end of line
  N-M   from N'th to M'th (included) byte, character or field
  -M    from first to M'th (included) byte, character or field

GNU coreutils online help: <http://www.gnu.org/software/coreutils/>
Full documentation at: <http://www.gnu.org/software/coreutils/cut>
or available locally via: info '(coreutils) cut invocation'
"""
        )


commands["/usr/bin/cut"] = Command_cut
commands["/bin/cut"] = Command_cut
commands["cut"] = Command_cut
