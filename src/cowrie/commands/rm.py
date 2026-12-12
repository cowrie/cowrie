# SPDX-FileCopyrightText: 2009-2011 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import getopt
from typing import TYPE_CHECKING, Any

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand

if TYPE_CHECKING:
    from collections.abc import Callable

commands: dict[str, Callable[..., Any]] = {}


class Command_rm(HoneyPotCommand):
    """
    rm command
    """

    def help(self) -> None:
        self.write(
            """Usage: rm [OPTION]... [FILE]...
Remove (unlink) the FILE(s).

 -f, --force           ignore nonexistent files and arguments, never prompt
 -i                    prompt before every removal
 -I                    prompt once before removing more than three files, or
                         when removing recursively; less intrusive than -i,
                         while still giving protection against most mistakes
      --interactive[=WHEN]  prompt according to WHEN: never, once (-I), or
                         always (-i); without WHEN, prompt always
      --one-file-system  when removing a hierarchy recursively, skip any
                         directory that is on a file system different from
                         that of the corresponding command line argument
      --no-preserve-root  do not treat '/' specially
      --preserve-root   do not remove '/' (default)
 -r, -R, --recursive   remove directories and their contents recursively
 -d, --dir             remove empty directories
 -v, --verbose         explain what is being done
     --help     display this help and exit
     --version  output version information and exit

By default, rm does not remove directories.  Use the --recursive (-r or -R)
option to remove each listed directory, too, along with all of its contents.

To remove a file whose name starts with a '-', for example '-foo',
use one of these commands:
 rm -- -foo

 rm ./-foo

Note that if you use rm to remove a file, it might be possible to recover
some of its contents, given sufficient expertise and/or time.  For greater
assurance that the contents are truly unrecoverable, consider using shred.

GNU coreutils online help: <http://www.gnu.org/software/coreutils/>
Full documentation at: <http://www.gnu.org/software/coreutils/rm>
or available locally via: info '(coreutils) rm invocation'\n"""
        )

    def paramError(self) -> None:
        self.errorWrite("Try 'rm --help' for more information\n")
        self.exit_code = 1

    def call(self) -> None:
        recursive = False
        force = False
        verbose = False
        preserve_root = True
        if not self.args:
            self.errorWrite("rm: missing operand\n")
            self.paramError()
            return

        try:
            optlist, args = getopt.gnu_getopt(
                self.args,
                "rRTfvh",
                [
                    "help",
                    "recursive",
                    "force",
                    "verbose",
                    "preserve-root",
                    "no-preserve-root",
                ],
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"rm: invalid option -- '{err.opt}'\n")
            self.paramError()
            self.exit()
            return

        for o, _a in optlist:
            if o in ("--recursive", "-r", "-R"):
                recursive = True
            elif o in ("--force", "-f"):
                force = True
            elif o in ("--verbose", "-v"):
                verbose = True
            elif o == "--preserve-root":
                preserve_root = True
            elif o == "--no-preserve-root":
                preserve_root = False
            elif o in ("--help", "-h"):
                self.help()
                return

        for operand in args:
            # Messages show a run of trailing slashes as one, except in "//".
            f = operand
            if len(f) > 2 and f.endswith("/"):
                f = f.rstrip("/") + "/"
            pname = self.fs.resolve_path(f, self.cwd)
            node = self.fs.getfile(pname, follow_symlinks=False)
            # An empty operand names no file, though it resolves to the
            # current directory.
            if node is None or not f:
                if not force:
                    self.errorWrite(
                        f"rm: cannot remove '{f}': No such file or directory\n"
                    )
                    self.exit_code = 1
                continue
            if node[fs.A_TYPE] == fs.T_DIR and not recursive:
                self.errorWrite(f"rm: cannot remove '{f}': Is a directory\n")
                self.exit_code = 1
                continue
            if f.rstrip("/").rsplit("/", 1)[-1] in (".", ".."):
                self.errorWrite(
                    f"rm: refusing to remove '.' or '..' directory: skipping '{f}'\n"
                )
                self.exit_code = 1
                continue
            if pname == "/":
                if preserve_root:
                    same = "" if f == "/" else " (same as '/')"
                    self.errorWrite(
                        f"rm: it is dangerous to operate recursively on '{f}'{same}\n"
                        "rm: use --no-preserve-root to override this failsafe\n"
                    )
                    self.exit_code = 1
                else:
                    for name in self.fs.listdir("/"):
                        self.fs.remove(f"/{name}")
                continue
            self.fs.remove(pname)
            if verbose:
                if node[fs.A_TYPE] == fs.T_DIR:
                    self.write(f"removed directory '{node[fs.A_NAME]}'\n")
                else:
                    self.write(f"removed '{node[fs.A_NAME]}'\n")


commands["/bin/rm"] = Command_rm
commands["rm"] = Command_rm
