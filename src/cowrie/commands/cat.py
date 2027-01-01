# SPDX-FileCopyrightText: 2010 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2018-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
cat command

"""

from __future__ import annotations

import getopt

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands = {}

CAT_VERSION = """cat (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Torbjorn Granlund and Richard M. Stallman.
"""


def show_nonprinting(data: bytes, show_tabs: bool) -> bytes:
    """
    GNU cat -v: ^ and M- notation for control and high bytes, except for
    TAB, which is shown as ^I only with -T.
    """
    out = bytearray()
    for ch in data:
        if ch == 9 and not show_tabs:
            out.append(ch)
            continue
        if ch >= 128:
            out += b"M-"
            ch -= 128
        if ch == 127:
            out += b"^?"
        elif ch >= 32:
            out.append(ch)
        else:
            out += b"^" + bytes([ch + 64])
    return bytes(out)


class Command_cat(HoneyPotCommand):
    """
    cat command
    """

    consumes_stdin = True
    closed_stdout_error = "standard output: Bad file descriptor"

    number = False
    number_nonblank = False
    squeeze_blank = False
    show_ends = False
    show_tabs = False
    nonprinting = False
    linenumber = 1
    # Like GNU cat: newlines in a row at the start of a line, at most 2.
    # 0 is the start of the output or the line after a non-empty one, and
    # -1 is the middle of a line.
    newlines = 0

    def start(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args,
                "AbeEnstTuv",
                [
                    "help",
                    "number",
                    "number-nonblank",
                    "show-all",
                    "show-ends",
                    "show-nonprinting",
                    "show-tabs",
                    "squeeze-blank",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            self.errorWrite(
                f"cat: invalid option -- '{err.opt}'\nTry 'cat --help' for more information.\n"
            )
            self.exit_code = 1
            self.exit()
            return

        for o, _a in optlist:
            if o == "--help":
                self.help()
                self.exit()
                return
            if o == "--version":
                self.write(CAT_VERSION)
                self.exit()
                return
            if o in ("-n", "--number"):
                self.number = True
            elif o in ("-b", "--number-nonblank"):
                self.number = True
                self.number_nonblank = True
            elif o in ("-s", "--squeeze-blank"):
                self.squeeze_blank = True
            elif o in ("-E", "--show-ends"):
                self.show_ends = True
            elif o in ("-T", "--show-tabs"):
                self.show_tabs = True
            elif o in ("-v", "--show-nonprinting"):
                self.nonprinting = True
            elif o in ("-A", "--show-all"):
                self.nonprinting = self.show_ends = self.show_tabs = True
            elif o == "-e":
                self.nonprinting = self.show_ends = True
            elif o == "-t":
                self.nonprinting = self.show_tabs = True

        if len(args) > 0:
            for arg in args:
                if arg == "-":
                    self.output(self.input_data)
                    continue

                pname = self.fs.resolve_path(arg, self.cwd)

                if self.fs.isdir(pname):
                    self.errorWrite(f"cat: {arg}: Is a directory\n")
                    self.exit_code = 1
                    continue

                try:
                    contents = self.fs.file_contents(pname)
                    self.output(contents)
                except FileNotFound:
                    self.errorWrite(f"cat: {arg}: No such file or directory\n")
                    # Like GNU cat, carry on with the rest but exit 1.
                    self.exit_code = 1
            self.exit()
        elif self.input_data is not None:
            self.output(self.input_data)
            self.exit()

    def formatting(self) -> bool:
        """
        True when an option changes what cat writes.
        """
        return (
            self.number
            or self.squeeze_blank
            or self.show_ends
            or self.show_tabs
            or self.nonprinting
        )

    def output(self, inb: bytes | None) -> None:
        """
        This is the cat output, with the options that change it
        """
        if inb is None:
            return

        lines = inb.split(b"\n")
        # What follows the last newline: nothing, or a line that does not end
        # in one. cat writes that line as it is and adds no newline.
        last = lines.pop()
        chunks = [(line, True) for line in lines]
        if last:
            chunks.append((last, False))
        for line, newline in chunks:
            if line == b"" and self.newlines >= 0:
                # An empty line. -s keeps only the first of several in a row,
                # and -b leaves it without a number.
                self.newlines = min(self.newlines + 1, 2)
                if self.newlines == 2 and self.squeeze_blank:
                    continue
                if self.number and not self.number_nonblank:
                    self.write_number()
            elif line:
                if self.newlines >= 0 and self.number:
                    self.write_number()
                # GNU cat -E shows the CR of a CRLF line ending as ^M
                crlf = newline and self.show_ends and line.endswith(b"\r")
                if crlf:
                    line = line[:-1]
                if self.nonprinting:
                    line = show_nonprinting(line, self.show_tabs)
                elif self.show_tabs:
                    line = line.replace(b"\t", b"^I")
                if crlf:
                    line += b"^M"
                self.writeBytes(line)
                self.newlines = -1
            if newline:
                if self.newlines == -1:
                    self.newlines = 0
                self.writeBytes(b"$\n" if self.show_ends else b"\n")

    def write_number(self) -> None:
        # GNU cat: the number right-aligned in six columns, then a tab.
        self.write(f"{self.linenumber:>6}\t")
        self.linenumber = self.linenumber + 1

    def lineReceived(self, line: str) -> None:
        """
        This function logs standard input from the user send to cat
        """
        self.protocol.events.dispatch(
            "cowrie.session.input",
            "INPUT (%(realm)s): %(input)s",
            realm="cat",
            input=line,
        )

        # A typed line is a complete line, whether or not its newline is kept.
        self.output(line.rstrip("\n").encode("utf-8") + b"\n")

    def eofReceived(self) -> None:
        """
        ctrl-d is end-of-file, time to terminate
        """
        data = self.stdin_log_contents() if self.input_data is None else None
        if data is not None:
            # Live exec-channel stdin (e.g. `cat > file`): the bytes were
            # streamed to the stdin log rather than buffered as input_data, so
            # start() left us parked for EOF. Emit them now, verbatim unless
            # an option changes the output, so a redirect target is not left
            # empty.
            if self.formatting():
                self.output(data)
            else:
                self.writeBytes(data)
        self.exit()

    def help(self) -> None:
        self.write(
            """Usage: cat [OPTION]... [FILE]...
Concatenate FILE(s) to standard output.

With no FILE, or when FILE is -, read standard input.

    -A, --show-all           equivalent to -vET
    -b, --number-nonblank    number nonempty output lines, overrides -n
    -e                       equivalent to -vE
    -E, --show-ends          display $ at end of each line
    -n, --number             number all output lines
    -s, --squeeze-blank      suppress repeated empty output lines
    -t                       equivalent to -vT
    -T, --show-tabs          display TAB characters as ^I
    -u                       (ignored)
    -v, --show-nonprinting   use ^ and M- notation, except for LFD and TAB
        --help     display this help and exit
        --version  output version information and exit

Examples:
    cat f - g  Output f's contents, then standard input, then g's contents.
    cat        Copy standard input to standard output.

GNU coreutils online help: <http://www.gnu.org/software/coreutils/>
Full documentation at: <http://www.gnu.org/software/coreutils/cat>
or available locally via: info '(coreutils) cat invocation'
"""
        )


commands["/bin/cat"] = Command_cat
commands["cat"] = Command_cat
