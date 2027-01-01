# SPDX-FileCopyrightText: 2020 Peter Šufliarsky
# SPDX-FileCopyrightText: 2020 Peter Sufliarsky <sufliarskyp@gmail.com>
# SPDX-FileCopyrightText: 2021-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
uniq command
"""

from __future__ import annotations

import getopt
import posixpath

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands = {}

UNIQ_HELP = """Usage: uniq [OPTION]... [INPUT [OUTPUT]]
Filter adjacent matching lines from INPUT (or standard input),
writing to OUTPUT (or standard output).

With no options, matching lines are merged to the first occurrence.

Mandatory arguments to long options are mandatory for short options too.
  -c, --count           prefix lines by the number of occurrences
  -d, --repeated        only print duplicate lines, one for each group
  -D                    print all duplicate lines
      --all-repeated[=METHOD]  like -D, but allow separating groups
                                 with an empty line;
                                 METHOD={none(default),prepend,separate}
  -f, --skip-fields=N   avoid comparing the first N fields
      --group[=METHOD]  show all items, separating groups with an empty line;
                          METHOD={separate(default),prepend,append,both}
  -i, --ignore-case     ignore differences in case when comparing
  -s, --skip-chars=N    avoid comparing the first N characters
  -u, --unique          only print unique lines
  -z, --zero-terminated     line delimiter is NUL, not newline
  -w, --check-chars=N   compare no more than N characters in lines
      --help     display this help and exit
      --version  output version information and exit

A field is a run of blanks (usually spaces and/or TABs), then non-blank
characters.  Fields are skipped before chars.

Note: 'uniq' does not detect repeated lines unless they are adjacent.
You may want to sort the input first, or use 'sort -u' without 'uniq'.
Also, comparisons honor the rules specified by 'LC_COLLATE'.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation at: <https://www.gnu.org/software/coreutils/uniq>
or available locally via: info '(coreutils) uniq invocation'
"""


UNIQ_VERSION = """uniq (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Richard M. Stallman and David MacKenzie.
"""


class Command_uniq(HoneyPotCommand):
    consumes_stdin = True
    count = False
    repeated = False
    unique = False
    ignore_case = False
    group: bytes | None = None
    group_key = b""
    group_size = 0
    outfile: str | None = None
    output: bytearray

    def start(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args,
                "cdiu",
                ["count", "repeated", "ignore-case", "unique", "help", "version"],
            )
        except getopt.GetoptError as err:
            if err.msg.endswith("must not have an argument"):
                self.errorWrite(
                    f"uniq: option '--{err.opt}' doesn't allow an argument\n"
                )
            elif err.msg.startswith("option --"):
                self.errorWrite(f"uniq: unrecognized option '--{err.opt}'\n")
            else:
                self.errorWrite(f"uniq: invalid option -- '{err.opt}'\n")
            self.errorWrite("Try 'uniq --help' for more information.\n")
            self.exit(1)
            return

        opts = {opt for opt, _arg in optlist}
        if "--help" in opts:
            self.writeBytes(UNIQ_HELP.encode())
            self.exit()
            return
        if "--version" in opts:
            self.write(UNIQ_VERSION)
            self.exit()
            return
        self.count = bool(opts & {"-c", "--count"})
        self.repeated = bool(opts & {"-d", "--repeated"})
        self.unique = bool(opts & {"-u", "--unique"})
        self.ignore_case = bool(opts & {"-i", "--ignore-case"})

        if len(args) > 2:
            self.errorWrite(f"uniq: extra operand '{args[2]}'\n")
            self.errorWrite("Try 'uniq --help' for more information.\n")
            self.exit(1)
            return

        self.outfile = args[1] if len(args) > 1 else None
        self.output = bytearray()

        name = args[0] if args else "-"
        if name != "-":
            path = self.fs.resolve_path(name, self.cwd)
            if self.fs.isdir(path):
                self.errorWrite(f"uniq: error reading '{name}': Is a directory\n")
                self.exit(1)
                return
            try:
                data = self.fs.file_contents(path)
            except FileNotFound:
                self.errorWrite(f"uniq: {name}: No such file or directory\n")
                self.exit(1)
                return
        elif self.input_data is not None:
            data = self.input_data
        else:
            return

        lines = data.split(b"\n")
        if not lines[-1]:
            lines.pop()
        for line in lines:
            self.add_line(line)
        self.flush_group()
        self.finish()

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm="uniq",
            input=line,
        )
        self.add_line(line.encode())

    def eofReceived(self) -> None:
        self.flush_group()
        self.finish()

    def finish(self) -> None:
        if self.outfile is not None and not self.write_file(
            self.outfile, len(self.output)
        ):
            return
        self.exit()

    def write_file(self, name: str, size: int) -> bool:
        """OUTPUT operand: create the output file with the size of the result."""
        path = self.fs.resolve_path(name, self.cwd)
        folder = posixpath.dirname(path)
        if self.fs.isdir(path) or not self.fs.isdir(folder):
            reason = (
                "Is a directory" if self.fs.isdir(path) else "No such file or directory"
            )
            self.errorWrite(f"uniq: {name}: {reason}\n")
            self.exit(1)
            return False
        self.fs.mkfile(path, self.user["uid"], self.user["gid"], size, 0o644)
        self.fs.update_size(path, size)
        return True

    def add_line(self, line: bytes) -> None:
        key = line.lower() if self.ignore_case else line
        if self.group is not None and key == self.group_key:
            self.group_size += 1
            return
        self.flush_group()
        self.group, self.group_key, self.group_size = line, key, 1

    def flush_group(self) -> None:
        if self.group is None:
            return
        if self.repeated and self.group_size < 2:
            return
        if self.unique and self.group_size > 1:
            return
        prefix = f"{self.group_size:7d} ".encode() if self.count else b""
        if self.outfile is None:
            self.writeBytes(prefix + self.group + b"\n")
        else:
            self.output += prefix + self.group + b"\n"


commands["/usr/bin/uniq"] = Command_uniq
commands["uniq"] = Command_uniq
