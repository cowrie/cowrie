# SPDX-FileCopyrightText: 2023 Masood Mansoori <masood.mansoori@gmail.com>
# SPDX-FileCopyrightText: 2023-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The `groups` command: group memberships of the session user or of
# ABOUTME: each named user, with GNU coreutils' options and messages.

from __future__ import annotations

from cowrie.shell.command import HoneyPotCommand

commands = {}

GROUPS_HELP = """Usage: groups [OPTION]... [USERNAME]...
Print group memberships for each USERNAME or, if no USERNAME is specified, for
the current process (which may differ if the groups database has changed).
      --help        display this help and exit
      --version     output version information and exit

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/groups>
or available locally via: info '(coreutils) groups invocation'
"""

GROUPS_VERSION = """groups (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by David MacKenzie and James Youngman.
"""

TRY_HELP = "Try 'groups --help' for more information.\n"

LONG_OPTIONS = ("help", "version")


def _parse_db(contents: bytes, fields: int) -> list[list[str]]:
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


class Command_groups(HoneyPotCommand):
    """``groups [OPTION]... [USERNAME]...``.

    With no USERNAME the session user's groups are printed on their own;
    each named user gets a ``user : groups`` line, and a name that is not
    a user is reported without stopping the rest, as coreutils does.
    Users and groups come from the session's /etc/passwd and /etc/group.
    """

    def call(self) -> None:
        users: list[str] = []
        args = list(self.args)
        while args:
            arg = args.pop(0)
            if arg == "--":
                users.extend(args)
                break
            if arg.startswith("--"):
                option, error = self.long_option(arg)
                if error:
                    self.errorWrite(f"groups: {error}\n{TRY_HELP}")
                    self.exit_code = 1
                    return
                # --help and --version act where they appear, so a bad
                # option after them is never read.
                self.write(GROUPS_HELP if option == "help" else GROUPS_VERSION)
                return
            if arg.startswith("-") and len(arg) > 1:
                self.errorWrite(f"groups: invalid option -- '{arg[1]}'\n{TRY_HELP}")
                self.exit_code = 1
                return
            users.append(arg)

        self.passwd_rows = _parse_db(self.read_db("/etc/passwd"), 7)
        self.group_rows = _parse_db(self.read_db("/etc/group"), 4)

        if not users:
            self.write(" ".join(self.groups_for(None)) + "\n")
            return
        for user in users:
            groups = self.groups_for(user)
            if groups is None:
                self.errorWrite(f"groups: '{user}': no such user\n")
                self.exit_code = 1
                continue
            self.write(f"{user} : {' '.join(groups)}\n")

    def long_option(self, arg: str) -> tuple[str, str]:
        """The option ``arg`` names and the message for a bad one (empty
        when it is --help or --version). Unambiguous abbreviations are
        accepted, as getopt_long accepts them."""
        name, has_value, _ = arg[2:].partition("=")
        if name in LONG_OPTIONS:
            matches = [name]
        else:
            matches = [option for option in LONG_OPTIONS if option.startswith(name)]
        if not matches:
            return "", f"unrecognized option '{arg}'"
        if len(matches) > 1:
            choices = " ".join(f"'--{option}'" for option in matches)
            return "", f"option '--{name}' is ambiguous; possibilities: {choices}"
        if has_value:
            return "", f"option '--{matches[0]}' doesn't allow an argument"
        return matches[0], ""

    def read_db(self, path: str) -> bytes:
        try:
            contents: bytes = self.fs.file_contents(path)
        except Exception:
            # A database the attacker removed reads as empty.
            return b""
        return contents

    def groups_for(self, user: str | None) -> list[str] | None:
        """The group names of the session user (``user`` None) or of a
        named user, primary group first; None when there is no such
        user. A primary group with no name in /etc/group is printed as
        its number, as coreutils prints it."""
        session_name = str(self.user["username"])
        if user is None or user == session_name:
            name = session_name
            gid = int(self.user.get("gid", self.user["uid"]))
        else:
            row = next((row for row in self.passwd_rows if row[0] == user), None)
            if row is None or not row[3].isdigit():
                return None
            name = row[0]
            gid = int(row[3])

        groups: list[str] = []
        seen: set[int] = set()
        primary = next(
            (
                row[0]
                for row in self.group_rows
                if row[2].isdigit() and int(row[2]) == gid
            ),
            None,
        )
        if primary is None and user in (None, session_name):
            # The session user's own group, which is not in /etc/group
            # for an account Cowrie made up at login.
            primary = name
        groups.append(primary if primary is not None else str(gid))
        seen.add(gid)
        for row in self.group_rows:
            if not row[2].isdigit() or int(row[2]) in seen:
                continue
            if name in row[3].split(","):
                groups.append(row[0])
                seen.add(int(row[2]))
        return groups


commands["groups"] = Command_groups
commands["/bin/groups"] = Command_groups
