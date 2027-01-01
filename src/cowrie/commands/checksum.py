# SPDX-FileCopyrightText: 2026 RLalithSeeker
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The md5sum, sha1sum, sha224sum, sha256sum, sha384sum and sha512sum
# ABOUTME: commands: print and check digests the way GNU coreutils 9.1 does.

from __future__ import annotations

import getopt
import hashlib
import re

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands = {}

# These only make sense together with --check, in the order GNU checks them.
CHECK_OPTIONS = ("ignore-missing", "status", "warn", "quiet", "strict")
SHORT_OPTIONS = {
    "-b": "binary",
    "-c": "check",
    "-t": "text",
    "-w": "warn",
    "-z": "zero",
}


# How a file name is written on a line that starts with a backslash.
ESCAPES = {"\\": "\\\\", "\n": "\\n", "\r": "\\r"}
UNESCAPES = {escape: char for char, escape in ESCAPES.items()}


def escape_name(name: str) -> tuple[str, str]:
    """What starts the line, and the file name as it is written there. A name
    with a backslash or a line break is escaped, and marked by a backslash."""
    escaped = "".join(ESCAPES.get(char, char) for char in name)
    return ("\\" if escaped != name else "", escaped)


def unescape_name(name: str) -> str | None:
    """The file name that was escaped, or None if it is not a valid escape."""
    if not re.fullmatch(r"(?:[^\\]|\\[\\nr])*", name):
        return None
    return re.sub(r"\\.", lambda match: UNESCAPES[match[0]], name)


def plural(number: int, one: str, many: str) -> str:
    return f"WARNING: {number} {one if number == 1 else many}"


class ChecksumCommand(HoneyPotCommand):
    """Common code of the checksum commands, which differ only in the digest."""

    consumes_stdin = True

    program: str
    # The name of the digest in --tag lines and messages
    digest: str
    standard: str
    manual: str

    def __init__(self, protocol, *args):
        super().__init__(protocol, *args)
        self.typed = bytearray()
        self.stdin_read = False
        self.pending: list[str] = []
        self.options: set[str] = set()
        # Digest by path, so that naming a file many times reads it only once.
        self.digests: dict[str, str] = {}

    def help(self) -> None:
        bits = hashlib.new(self.digest.lower(), usedforsecurity=False).digest_size * 8
        self.write(
            f"""Usage: {self.program} [OPTION]... [FILE]...
Print or check {self.digest} ({bits}-bit) checksums.

With no FILE, or when FILE is -, read standard input.
  -b, --binary          read in binary mode
  -c, --check           read checksums from the FILEs and check them
      --tag             create a BSD-style checksum
  -t, --text            read in text mode (default)
  -z, --zero            end each output line with NUL, not newline,
                          and disable file name escaping

The following five options are useful only when verifying checksums:
      --ignore-missing  don't fail or report status for missing files
      --quiet           don't print OK for each successfully verified file
      --status          don't output anything, status code shows success
      --strict          exit non-zero for improperly formatted checksum lines
  -w, --warn            warn about improperly formatted checksum lines

      --help        display this help and exit
      --version     output version information and exit

The sums are computed as described in {self.standard}.
When checking, the input should be a former output of this program.
The default mode is to print a line with: checksum, a space,
a character indicating input mode ('*' for binary, ' ' for text
or where binary is insignificant), and name for each FILE.

Note: There is no difference between binary mode and text mode on GNU systems.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Report any translation bugs to <https://translationproject.org/team/>
Full documentation <https://www.gnu.org/software/coreutils/{self.program}>
or available locally via: info '(coreutils) {self.manual}'
"""
        )

    def version(self) -> None:
        self.write(
            f"{self.program} (GNU coreutils) 9.1\n"
            "Copyright (C) 2022 Free Software Foundation, Inc.\n"
            "License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n"
            "This is free software: you are free to change and redistribute it.\n"
            "There is NO WARRANTY, to the extent permitted by law.\n"
            "\n"
            "Written by Ulrich Drepper, Scott Miller, and David Madore.\n"
        )

    def error(self, message: str) -> None:
        self.errorWrite(f"{self.program}: {message}\n")

    def usage_error(self, message: str) -> None:
        self.error(message)
        self.errorWrite(f"Try '{self.program} --help' for more information.\n")
        self.exit(1)

    def start(self) -> None:
        try:
            optlist, args = getopt.gnu_getopt(
                self.args,
                "bctwz",
                [
                    "binary",
                    "check",
                    "tag",
                    "text",
                    "zero",
                    *CHECK_OPTIONS,
                    "help",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            if err.msg.endswith("must not have an argument"):
                self.usage_error(f"option '--{err.opt}' doesn't allow an argument")
            elif err.msg.startswith("option --"):
                self.usage_error(f"unrecognized option '--{err.opt}'")
            else:
                self.usage_error(f"invalid option -- '{err.opt}'")
            return

        # Of --binary and --text, and of --status, --warn and --quiet, the last one counts.
        for opt, _arg in optlist:
            name = SHORT_OPTIONS.get(opt, opt.removeprefix("--"))
            if name == "help":
                self.help()
                self.exit()
                return
            if name == "version":
                self.version()
                self.exit()
                return
            if name in ("binary", "text"):
                self.options -= {"binary", "text"}
            elif name in ("status", "warn", "quiet"):
                self.options -= {"status", "warn", "quiet"}
            self.options.add(name)

        problem = self.option_problem()
        if problem:
            self.usage_error(problem)
            return

        self.pending = args or ["-"]
        self.run_pending()

    def option_problem(self) -> str | None:
        """What is wrong with the combination of options, if anything."""
        if "tag" in self.options and "text" in self.options:
            return "--tag does not support --text mode"
        if "check" in self.options:
            if "zero" in self.options:
                return "the --zero option is not supported when verifying checksums"
            if "tag" in self.options:
                return "the --tag option is meaningless when verifying checksums"
            if self.options & {"binary", "text"}:
                return (
                    "the --binary and --text options are meaningless"
                    " when verifying checksums"
                )
            return None
        for name in CHECK_OPTIONS:
            if name in self.options:
                return (
                    f"the --{name} option is meaningful only when verifying checksums"
                )
        return None

    def run_pending(self) -> None:
        """Handle the operands in order. Typed standard input pauses this until
        end of file; eofReceived resumes it."""
        while self.pending:
            name = self.pending[0]
            if name == "-" and self.input_data is None and not self.stdin_read:
                return
            self.pending.pop(0)
            if "check" in self.options:
                self.check(name)
            else:
                self.print_digest(name)
        self.exit()

    def read(self, name: str) -> bytes | None:
        """The contents of an operand, or None after the error is printed."""
        if name == "-":
            data = b"" if self.stdin_read else (self.input_data or b"")
            self.stdin_read = True
            return data
        path = self.fs.resolve_path(name, self.cwd)
        if self.fs.isdir(path):
            self.error(f"{name}: Is a directory")
            return None
        try:
            return bytes(self.fs.file_contents(path))
        except FileNotFound:
            self.error(f"{name}: No such file or directory")
            return None

    def hexdigest(self, name: str) -> str | None:
        """The digest of an operand, or None after the error is printed."""
        path = name if name == "-" else self.fs.resolve_path(name, self.cwd)
        if name != "-" and path in self.digests:
            return self.digests[path]
        data = self.read(name)
        if data is None:
            return None
        digest = hashlib.new(self.digest.lower(), data, usedforsecurity=False)
        self.digests[path] = digest.hexdigest()
        return self.digests[path]

    def print_digest(self, name: str) -> None:
        digest = self.hexdigest(name)
        if digest is None:
            self.exit_code = 1
            return
        mark = ""
        end = "\0"
        if "zero" not in self.options:
            mark, name = escape_name(name)
            end = "\n"
        if "tag" in self.options:
            self.write(f"{mark}{self.digest} ({name}) = {digest}{end}")
            return
        mode = "*" if "binary" in self.options else " "
        self.write(f"{mark}{digest} {mode}{name}{end}")

    def parse_line(self, line: str) -> tuple[str, str] | None:
        """The digest and file name of a line to check, written with or without --tag."""
        size = hashlib.new(self.digest.lower(), usedforsecurity=False).digest_size * 2
        line = line.lstrip(" \t")
        escaped = line.startswith("\\")
        line = line.removeprefix("\\")
        tagged = re.fullmatch(
            rf"{self.digest} ?\((.*)\)[ \t]*=[ \t]*([0-9a-fA-F]{{{size}}})", line
        )
        plain = re.fullmatch(rf"([0-9a-fA-F]{{{size}}})[ \t][ *]?(.+)", line)
        if tagged:
            digest, name = tagged[2], tagged[1]
        elif plain:
            digest, name = plain[1], plain[2]
        else:
            return None
        unescaped = unescape_name(name) if escaped else name
        return None if unescaped is None else (digest.lower(), unescaped)

    def check(self, name: str) -> None:
        source = "'standard input'" if name == "-" else name
        if name != "-" and self.fs.isdir(self.fs.resolve_path(name, self.cwd)):
            self.error(f"{name}: read error")
            self.exit_code = 1
            return
        data = self.read(name)
        if data is None:
            self.exit_code = 1
            return

        status = "status" in self.options
        ignore_missing = "ignore-missing" in self.options
        well_formed = False
        matched = mismatched = unreadable = malformed = 0
        for number, raw in enumerate(data.split(b"\n"), 1):
            line = raw.decode("utf-8", "replace").removesuffix("\r")
            if not line or line.startswith("#"):
                continue
            entry = self.parse_line(line)
            if entry is None or (name == "-" and entry[1] == "-"):
                malformed += 1
                if "warn" in self.options:
                    self.error(
                        f"{source}: {number}:"
                        f" improperly formatted {self.digest} checksum line"
                    )
                continue

            well_formed = True
            expected, filename = entry
            if (
                ignore_missing
                and filename != "-"
                and not self.fs.exists(self.fs.resolve_path(filename, self.cwd))
            ):
                continue
            digest = self.hexdigest(filename)
            if digest is None:
                unreadable += 1
                result = "FAILED open or read"
            elif digest == expected:
                matched += 1
                result = "OK"
            else:
                mismatched += 1
                result = "FAILED"
            if not status and not (result == "OK" and "quiet" in self.options):
                self.write(f"{''.join(escape_name(filename))}: {result}\n")

        if not well_formed:
            self.error(f"{source}: no properly formatted checksum lines found")
        elif not status:
            if malformed:
                self.error(
                    plural(
                        malformed,
                        "line is improperly formatted",
                        "lines are improperly formatted",
                    )
                )
            if unreadable:
                self.error(
                    plural(
                        unreadable,
                        "listed file could not be read",
                        "listed files could not be read",
                    )
                )
            if mismatched:
                self.error(
                    plural(
                        mismatched,
                        "computed checksum did NOT match",
                        "computed checksums did NOT match",
                    )
                )
            if ignore_missing and not matched:
                self.error(f"{source}: no file was verified")

        if (
            not matched
            or mismatched
            or unreadable
            or (malformed and "strict" in self.options)
        ):
            self.exit_code = 1

    def lineReceived(self, line: str) -> None:
        self.protocol.events.dispatch(
            "cowrie.command.input",
            "INPUT (%(realm)s): %(input)s",
            realm=self.program,
            input=line,
        )
        self.typed += line.encode("utf8") + b"\n"

    def eofReceived(self) -> None:
        if self.exited:
            return
        live = self.stdin_log_contents()
        self.input_data = live if live is not None else bytes(self.typed)
        self.run_pending()


class Command_md5sum(ChecksumCommand):
    program = "md5sum"
    digest = "MD5"
    standard = "RFC 1321"
    manual = "md5sum invocation"


class Command_sha1sum(ChecksumCommand):
    program = "sha1sum"
    digest = "SHA1"
    standard = "FIPS-180-1"
    manual = "sha1sum invocation"


class Command_sha224sum(ChecksumCommand):
    program = "sha224sum"
    digest = "SHA224"
    standard = "RFC 3874"
    manual = "sha2 utilities"


class Command_sha256sum(ChecksumCommand):
    program = "sha256sum"
    digest = "SHA256"
    standard = "FIPS-180-2"
    manual = "sha2 utilities"


class Command_sha384sum(ChecksumCommand):
    program = "sha384sum"
    digest = "SHA384"
    standard = "FIPS-180-2"
    manual = "sha2 utilities"


class Command_sha512sum(ChecksumCommand):
    program = "sha512sum"
    digest = "SHA512"
    standard = "FIPS-180-2"
    manual = "sha2 utilities"


for command in (
    Command_md5sum,
    Command_sha1sum,
    Command_sha224sum,
    Command_sha256sum,
    Command_sha384sum,
    Command_sha512sum,
):
    commands[f"/usr/bin/{command.program}"] = command
    commands[command.program] = command
