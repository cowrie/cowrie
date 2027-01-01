# SPDX-FileCopyrightText: 2026 Abolfazl Ranjbaran
# SPDX-FileCopyrightText: 2022 Free Software Foundation, Inc.
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The `id` command: user and group IDs of the session user or of named
# ABOUTME: users, with GNU coreutils' -u/-g/-G/-n/-r/-z options and messages.

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from cowrie.shell.command import HoneyPotCommand

commands = {}

ID_HELP = """Usage: id [OPTION]... [USER]...
Print user and group information for each specified USER,
or (when USER omitted) for the current process.

  -a             ignore, for compatibility with other versions
  -Z, --context  print only the security context of the process
  -g, --group    print only the effective group ID
  -G, --groups   print all group IDs
  -n, --name     print a name instead of a number, for -u,-g,-G
  -r, --real     print the real ID instead of the effective ID, with -u,-g,-G
  -u, --user     print only the effective user ID
  -z, --zero     delimit entries with NUL characters, not whitespace;
                   not permitted in default format
      --help     display this help and exit
      --version  output version information and exit

Without any OPTION, print some useful set of identified information.

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/id>
or available locally via: info '(coreutils) id invocation'
"""

ID_VERSION = """id (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by Arnold Robbins and David MacKenzie.
"""

TRY_HELP = "Try 'id --help' for more information.\n"

# Short option letters and the flag each one sets.
SHORT_OPTIONS = {
    "a": None,
    "Z": "context",
    "g": "group",
    "G": "groups",
    "n": "name",
    "r": "real",
    "u": "user",
    "z": "zero",
}
LONG_OPTIONS = (
    "context",
    "group",
    "groups",
    "name",
    "real",
    "user",
    "zero",
    "help",
    "version",
)


@dataclass
class Account:
    """What ``id`` reports for one user: IDs and the names they resolve to
    (None when the database has no name for the ID)."""

    uid: int
    gid: int
    user_name: str | None
    group_name: str | None
    groups: list[tuple[int, str | None]] = field(default_factory=list)


def parse_db(contents: bytes, fields: int) -> list[list[str]]:
    """Split a colon-separated database such as /etc/passwd into rows with
    at least ``fields`` fields, skipping blank, comment and short lines."""
    rows = []
    for raw in contents.decode("utf-8", errors="replace").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        row = line.split(":")
        if len(row) >= fields:
            rows.append(row)
    return rows


def parse_long_option(arg: str, options: tuple[str, ...]) -> tuple[str, str]:
    """The long option ``arg`` names among ``options``, or the message for
    a bad one. Unambiguous abbreviations are accepted, as getopt_long
    accepts them. Shared with groups, whose options are --help/--version."""
    name, has_value, _ = arg[2:].partition("=")
    if name in options:
        matches = [name]
    else:
        matches = [option for option in options if option.startswith(name)]
    if not matches:
        return "", f"unrecognized option '{arg}'"
    if len(matches) > 1:
        choices = " ".join(f"'--{option}'" for option in matches)
        return "", f"option '--{name}' is ambiguous; possibilities: {choices}"
    if has_value:
        return "", f"option '--{matches[0]}' doesn't allow an argument"
    return matches[0], ""


def read_db(fs: Any, path: str) -> bytes:
    """The session's copy of a database file such as /etc/passwd; a
    database the attacker removed reads as empty."""
    try:
        contents: bytes = fs.file_contents(path)
    except Exception:
        return b""
    return contents


def _to_int(text: str) -> int | None:
    return int(text) if text.isdigit() else None


class Command_id(HoneyPotCommand):
    """``id [OPTION]... [USER]...``.

    Bots run ``id -u`` (is this root?) and ``id -un`` straight after login,
    so the options have to give the answer coreutils gives. Users and groups
    come from the session's /etc/passwd and /etc/group, so an account the
    attacker added there is reported like any other.
    """

    def call(self) -> None:
        flags, users, error = self.parse_args(list(self.args))
        if error:
            self.errorWrite(f"id: {error}\n{TRY_HELP}")
            self.exit_code = 1
            return
        if "help" in flags:
            self.write(ID_HELP)
            return
        if "version" in flags:
            self.write(ID_VERSION)
            return

        only = [name for name in ("user", "group", "groups") if name in flags]
        # The order of these checks is coreutils' own.
        if "context" in flags:
            self.fail("--context (-Z) works only on an SELinux-enabled kernel")
            return
        if len(only) > 1:
            self.fail('cannot print "only" of more than one choice')
            return
        if not only and ({"name", "real"} & flags):
            self.fail("printing only names or real IDs requires -u, -g, or -G")
            return
        if not only and "zero" in flags:
            self.fail("option --zero not permitted in default format")
            return

        self.passwd_rows = parse_db(self.read_db("/etc/passwd"), 7)
        self.group_rows = parse_db(self.read_db("/etc/group"), 4)
        use_name = "name" in flags
        zero = "zero" in flags
        terminator = b"\0" if zero else b"\n"

        targets: list[str | None] = list(users) if users else [None]
        for target in targets:
            account = self.lookup(target)
            if account is None:
                self.errorWrite(f"id: '{target}': no such user\n")
                self.exit_code = 1
                continue
            if not only:
                self.writeBytes(self.full_format(account).encode() + b"\n")
            elif only[0] == "user":
                entry = self.entry(account.uid, account.user_name, use_name, "user")
                self.writeBytes(entry + terminator)
            elif only[0] == "group":
                entry = self.entry(account.gid, account.group_name, use_name, "group")
                self.writeBytes(entry + terminator)
            else:
                entries = [
                    self.entry(gid, name, use_name, "group")
                    for gid, name in account.groups
                ]
                if zero:
                    output = b"".join(entry + b"\0" for entry in entries)
                    if len(targets) > 1:
                        # NUL-delimited lists of several users are kept
                        # apart by an empty entry.
                        output += b"\0"
                else:
                    output = b" ".join(entries) + b"\n"
                self.writeBytes(output)

    def fail(self, message: str) -> None:
        self.errorWrite(f"id: {message}\n")
        self.exit_code = 1

    def parse_args(self, args: list[str]) -> tuple[set[str], list[str], str]:
        """Parse options the way getopt_long does: in order, permuting
        operands to the end, with unambiguous abbreviations of long options.
        --help and --version take effect where they appear, so a bad option
        after them is never reached. Returns the flags, the users and the
        message for a bad option (empty when there is none)."""
        flags: set[str] = set()
        users: list[str] = []
        while args:
            arg = args.pop(0)
            if arg == "--":
                users.extend(args)
                break
            if arg.startswith("--"):
                flag, error = self.long_option(arg)
                if error:
                    return flags, users, error
                flags.add(flag)
                if flag in ("help", "version"):
                    break
            elif arg.startswith("-") and len(arg) > 1:
                for letter in arg[1:]:
                    if letter not in SHORT_OPTIONS:
                        return flags, users, f"invalid option -- '{letter}'"
                    short_flag = SHORT_OPTIONS[letter]
                    if short_flag:
                        flags.add(short_flag)
            else:
                users.append(arg)
        return flags, users, ""

    @staticmethod
    def long_option(arg: str) -> tuple[str, str]:
        """The long option ``arg`` names, or the message for a bad one."""
        return parse_long_option(arg, LONG_OPTIONS)

    def read_db(self, path: str) -> bytes:
        return read_db(self.fs, path)

    def user_name_for(self, uid: int) -> str | None:
        for row in self.passwd_rows:
            if _to_int(row[2]) == uid:
                return row[0]
        if uid == self.user["uid"]:
            # A session user that is not in /etc/passwd.
            return str(self.user["username"])
        return None

    def group_name_for(self, gid: int, owner: str | None) -> str | None:
        for row in self.group_rows:
            if _to_int(row[2]) == gid:
                return row[0]
        if owner is not None and gid == self.user.get("gid", self.user["uid"]):
            # The session user's own group, which is not in /etc/group
            # for an account Cowrie made up at login.
            return owner
        return None

    def lookup(self, target: str | None) -> Account | None:
        """The account of the session user (``target`` None) or of a named
        user, looked up by name and then, for a number, by UID."""
        session_name = str(self.user["username"])
        if target is None or target == session_name:
            uid = int(self.user["uid"])
            gid = int(self.user.get("gid", uid))
            name = self.user_name_for(uid) or session_name
            return self.account(uid, gid, name)
        row = next((row for row in self.passwd_rows if row[0] == target), None)
        if row is None and target.isdigit():
            row = next((row for row in self.passwd_rows if row[2] == target), None)
        if row is None:
            return None
        row_uid = _to_int(row[2])
        row_gid = _to_int(row[3])
        if row_uid is None or row_gid is None:
            return None
        return self.account(row_uid, row_gid, row[0])

    def account(self, uid: int, gid: int, name: str) -> Account:
        """Build the report for the account ``name``. As in coreutils, the
        names printed for the IDs are looked up from the IDs (a second
        account with UID 0 is reported as root), while the supplementary
        groups are the ones that list ``name`` as a member."""
        group_name = self.group_name_for(gid, name)
        groups: list[tuple[int, str | None]] = [(gid, group_name)]
        for row in self.group_rows:
            member_gid = _to_int(row[2])
            if member_gid is None or member_gid in (g for g, _ in groups):
                continue
            if name in row[3].split(","):
                groups.append((member_gid, row[0]))
        return Account(uid, gid, self.user_name_for(uid), group_name, groups)

    def entry(self, number: int, name: str | None, use_name: bool, kind: str) -> bytes:
        if not use_name:
            return str(number).encode()
        if name is None:
            self.errorWrite(f"id: cannot find name for {kind} ID {number}\n")
            self.exit_code = 1
            return str(number).encode()
        return name.encode()

    @staticmethod
    def full_format(account: Account) -> str:
        def named(number: int, name: str | None) -> str:
            return f"{number}({name})" if name is not None else str(number)

        groups = ",".join(named(gid, name) for gid, name in account.groups)
        return (
            f"uid={named(account.uid, account.user_name)} "
            f"gid={named(account.gid, account.group_name)} "
            f"groups={groups}"
        )


commands["/usr/bin/id"] = Command_id
commands["id"] = Command_id
