# SPDX-FileCopyrightText: 2025 Onder7994
# SPDX-FileCopyrightText: 2025-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
find command
"""

from __future__ import annotations

import fnmatch
import posixpath
import time

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import A_CONTENTS, A_NAME, A_TYPE, T_DIR, T_FILE, T_LINK, Node
from cowrie.shell.honeypot import MAX_SECONDS_PER_TURN

commands = {}


class Command_find(HoneyPotCommand):
    """
    find command
    """

    def start(self) -> None:
        self.maxdepth: int = 20
        self.name_pattern = None
        self.type_filter = None

        # Start points come first, up to the first word of the expression
        idx = 0
        while idx < len(self.args) and not self._starts_expression(self.args[idx]):
            idx += 1
        start_points = self.args[:idx] or ["."]

        while idx < len(self.args):
            arg = self.args[idx]

            if arg == "-name":
                idx += 1
                if idx >= len(self.args):
                    self.errorWrite("find: missing argument to `-name`\n")
                    self.exit(1)
                    return
                self.name_pattern = self.args[idx]

            elif arg == "-type":
                idx += 1
                if idx >= len(self.args):
                    self.errorWrite("find: missing argument to `-type`\n")
                    self.exit(1)
                    return
                val = self.args[idx]
                if val in ("f", "d"):
                    self.type_filter = val
                else:
                    self.errorWrite("find: unknown argument to -type. Use 'f' or 'd'\n")
                    self.exit(1)
                    return

            elif arg == "-maxdepth":
                idx += 1
                if idx >= len(self.args):
                    self.errorWrite("find: missing argument to `-maxdepth`\n")
                    self.exit(1)
                    return
                try:
                    self.maxdepth = int(self.args[idx])
                except ValueError:
                    self.errorWrite("find: maxdepth must be an integer\n")
                    self.exit(1)
                    return

            elif not self._starts_expression(arg):
                self.errorWrite(f"find: paths must precede expression: `{arg}'\n")
                if self.fs.lexists(self.fs.resolve_path(arg, self.cwd)):
                    # Every option above takes one value, so the word two
                    # back is the option this one follows.
                    self.errorWrite(
                        "find: possible unquoted pattern after predicate "
                        f"`{self.args[idx - 2]}'?\n"
                    )
                self.exit(1)
                return

            else:
                self.errorWrite(f"find: unknown argument '{arg}'\n")
                self.exit(1)
                return

            idx += 1

        started = time.thread_time()
        for start_point in start_points:
            # Many start points on a large tree would hold the reactor. Stop
            # where the shell stops a line of as many find commands.
            if time.thread_time() - started > MAX_SECONDS_PER_TURN:
                self.exit_code = 1
                break
            start = None
            if start_point:
                start = self.fs.getfile(
                    self.fs.resolve_path(start_point, self.cwd), follow_symlinks=False
                )
            if start is None:
                self.errorWrite(f"find: '{start_point}': No such file or directory\n")
                self.exit_code = 1
                continue
            self.find_recursive(start_point, start, 0)
        self.exit()

    @staticmethod
    def _starts_expression(arg: str) -> bool:
        return arg.startswith("-") or arg in ("(", ")", "!", ",")

    def find_recursive(self, path: str, node: Node, depth: int) -> None:
        """
        Walk the tree from node, which is the filesystem entry at path. The
        path is printed as it is, so it starts with the start point as typed.
        Children are reached through the node itself, so the walk never
        looks up a path from / again.
        """
        if depth > self.maxdepth:
            return
        try:
            if self._match(path, node):
                self.write(f"{path}\n")

            # A link given as the start path is followed. Like GNU find's
            # default -P, links below it are listed but not followed.
            if depth == 0 and node[A_TYPE] == T_LINK:
                target = self.fs.getfile(self.fs.resolve_path(path, self.cwd))
                if target is None:
                    return
                node = target

            if node[A_TYPE] == T_DIR:
                for child in node[A_CONTENTS]:
                    if child[A_NAME] in (".", ".."):
                        continue
                    full_path = posixpath.join(path, child[A_NAME])
                    self.find_recursive(full_path, child, depth + 1)
        except Exception as e:
            self.errorWrite(f"find: error accessing {path}: {e}\n")

    def _match(self, path: str, node: Node) -> bool:
        basename = posixpath.basename(path.rstrip("/"))

        if self.name_pattern and not fnmatch.fnmatch(basename, self.name_pattern):
            return False

        if self.type_filter == "f" and node[A_TYPE] != T_FILE:
            return False
        if self.type_filter == "d" and node[A_TYPE] != T_DIR:
            return False

        return True


commands["find"] = Command_find
commands["/bin/find"] = Command_find
