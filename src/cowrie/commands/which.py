# SPDX-FileCopyrightText: 2013 Bas Stottelaar <basstottelaar [AT] gmail [DOT] com>
# SPDX-FileCopyrightText: 2015-2022 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Emulates which as debianutils ships it: the first match on PATH
# ABOUTME: for each name, every match with -a, and its exit statuses.

from __future__ import annotations

import getopt

from cowrie.shell.command import HoneyPotCommand

commands = {}


class Command_which(HoneyPotCommand):
    # Do not resolve args
    resolve_args = False

    def call(self) -> None:
        """
        Look up each argument on PATH and print its first match, or every
        match with -a. The status is 1 when a name is not found or none is
        given, 2 for an unknown option.
        """
        try:
            optlist, names = getopt.getopt(self.args, "a")
        except getopt.GetoptError as err:
            self.errorWrite(f"Illegal option -{err.opt}\n")
            self.write("Usage: /usr/bin/which [-a] args\n")
            self.exit_code = 2
            return
        all_matches = bool(optlist)

        if not names:
            self.exit_code = 1
            return

        for name in names:
            if not self.locate(name, all_matches):
                # A name not found prints nothing but makes which fail.
                self.exit_code = 1

    def locate(self, name: str, all_matches: bool) -> bool:
        """
        Print the first match of one name, or every match with -a, and
        return whether there is one.
        """
        if "/" in name:
            # A name with a slash is a path, not looked up on PATH.
            if not self.is_command(self.fs.resolve_path(name, self.cwd)):
                return False
            self.write(f"{name}\n")
            return True
        found = False
        for path in self.environ.get("PATH", "").split(":"):
            directory = path or "."
            resolved = self.fs.resolve_path(
                name, self.fs.resolve_path(directory, self.cwd)
            )
            if self.is_command(resolved):
                self.write(f"{directory}/{name}\n")
                found = True
                if not all_matches:
                    break
        return found

    def is_command(self, path: str) -> bool:
        """
        A regular file the session user may execute. A file with no
        execute bit for them, such as /etc/passwd, is not a command
        and which does not name it.
        """
        return bool(
            self.fs.isfile(path)
            and self.fs.is_executable(
                path, int(self.user["uid"]), int(self.user["gid"])
            )
        )


commands["which"] = Command_which
