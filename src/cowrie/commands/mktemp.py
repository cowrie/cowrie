# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: mktemp as in GNU coreutils: create an empty file or directory with
# ABOUTME: a random name and print that name.

from __future__ import annotations

import getopt
import posixpath
import random
import string

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import PermissionDenied

commands = {}

DEFAULT_TEMPLATE = "tmp.XXXXXXXXXX"
LETTERS = string.ascii_letters + string.digits
# Where a name goes when no directory is given.
DEFAULT_TMPDIR = "/tmp"  # NOSONAR - a directory of the emulated filesystem

HELP = """Usage: mktemp [OPTION]... [TEMPLATE]
Create a temporary file or directory, safely, and print its name.
TEMPLATE must contain at least 3 consecutive 'X's in last component.
If TEMPLATE is not specified, use tmp.XXXXXXXXXX, and --tmpdir is implied.
Files are created u+rw, and directories u+rwx, minus umask restrictions.

  -d, --directory     create a directory, not a file
  -u, --dry-run       do not create anything; merely print a name (unsafe)
  -q, --quiet         suppress diagnostics about file/dir-creation failure
      --suffix=SUFF   append SUFF to TEMPLATE; SUFF must not contain a slash.
                        This option is implied if TEMPLATE does not end in X
  -p DIR, --tmpdir[=DIR]  interpret TEMPLATE relative to DIR; if DIR is not
                        specified, use $TMPDIR if set, else /tmp.  With
                        this option, TEMPLATE must not be an absolute name;
                        unlike with -t, TEMPLATE may contain slashes, but
                        mktemp creates only the final component
  -t                  interpret TEMPLATE as a single file name component,
                        relative to a directory: $TMPDIR, if set; else the
                        directory specified via -p; else /tmp [deprecated]
      --help        display this help and exit
      --version     output version information and exit

GNU coreutils online help: <https://www.gnu.org/software/coreutils/>
Full documentation <https://www.gnu.org/software/coreutils/mktemp>
or available locally via: info '(coreutils) mktemp invocation'
"""


class Command_mktemp(HoneyPotCommand):
    def fail(self, message: str, *, usage: bool = False) -> None:
        hint = "Try 'mktemp --help' for more information.\n" if usage else ""
        self.errorWrite(f"mktemp: {message}\n{hint}")
        self.exit_code = 1

    def call(self) -> None:
        # getopt has no option with an argument that may be missing.
        args = ["--tmpdir=" if arg == "--tmpdir" else arg for arg in self.args]
        try:
            opts, templates = getopt.gnu_getopt(
                args,
                "duqp:t",
                [
                    "directory",
                    "dry-run",
                    "quiet",
                    "suffix=",
                    "tmpdir=",
                    "help",
                    "version",
                ],
            )
        except getopt.GetoptError as err:
            if "requires" in err.msg:
                self.fail(f"option requires an argument -- '{err.opt}'", usage=True)
            elif len(err.opt) > 1:
                self.fail(f"unrecognized option '--{err.opt}'", usage=True)
            else:
                self.fail(f"invalid option -- '{err.opt}'", usage=True)
            return
        options = dict(opts)
        if "--help" in options:
            self.write(HELP)
            return
        if "--version" in options:
            self.write("mktemp (GNU coreutils) 9.1\n")
            return
        if len(templates) > 1:
            self.fail("too many templates", usage=True)
            return
        self.quiet = "-q" in options or "--quiet" in options
        name = self.template(options, templates)
        if name is not None:
            self.create(
                *name,
                directory="-d" in options or "--directory" in options,
                dry_run="-u" in options or "--dry-run" in options,
            )

    def template(
        self, options: dict[str, str], templates: list[str]
    ) -> tuple[str, str] | None:
        """The template and its suffix, or None with the error written."""
        template = templates[0] if templates else DEFAULT_TEMPLATE
        suffix = options.get("--suffix")
        if suffix is None:
            # Everything after the last X is the suffix.
            end = template.rfind("X") + 1
            template, suffix = template[:end] or template, template[end:] if end else ""
        elif not template.endswith("X"):
            self.fail(f"with --suffix, template '{template}' must end in X")
            return None
        if "/" in suffix:
            self.fail(f"invalid suffix '{suffix}', contains directory separator")
            return None
        if not template.endswith("XXX"):
            self.fail(f"too few X's in template '{template}{suffix}'")
            return None
        directory = self.directory(options, template, default=not templates)
        if directory is None:
            return None
        return posixpath.join(directory, template), suffix

    def directory(
        self, options: dict[str, str], template: str, *, default: bool
    ) -> str | None:
        """The directory the template is relative to, "" for the working
        directory, or None with the error written for a template that does not
        go with the options. ``default`` says that no template was given."""
        chosen = options.get("-p", options.get("--tmpdir"))
        # `TMPDIR=/x mktemp` sets the variable for this command only.
        tmpdir: str | None = self.pp.assignments.get(
            "TMPDIR", self.environ.get("TMPDIR")
        )
        if "-t" in options:
            if "/" in template:
                self.fail(
                    f"invalid template, '{template}', contains directory separator"
                )
                return None
            return tmpdir or chosen or DEFAULT_TMPDIR
        if chosen is None and not default:
            return ""
        if template.startswith("/"):
            self.fail(
                f"invalid template, '{template}'; with --tmpdir, it may not be absolute"
            )
            return None
        return chosen or tmpdir or DEFAULT_TMPDIR

    def create(
        self, template: str, suffix: str, *, directory: bool, dry_run: bool
    ) -> None:
        """Replace the X's at the end of ``template``, create the file or the
        directory and print its name."""
        length = len(template) - len(template.rstrip("X"))
        while True:
            name = template[:-length] + "".join(random.choices(LETTERS, k=length))
            name += suffix
            path = self.fs.resolve_path(name, self.cwd)
            if not self.fs.exists(path):
                break
        error = None
        if not dry_run:
            error = self.make(path, directory=directory)
        if error is None:
            self.write(f"{name}\n")
            return
        self.exit_code = 1
        if not self.quiet:
            kind = "directory" if directory else "file"
            self.fail(
                f"failed to create {kind} via template '{template}{suffix}': {error}"
            )

    def make(self, path: str, *, directory: bool) -> str | None:
        """Create ``path``. Returns the reason when that fails."""
        parent = posixpath.dirname(path)
        if not self.fs.exists(parent):
            return "No such file or directory"
        if not self.fs.isdir(parent):
            return "Not a directory"
        uid, gid = self.user["uid"], self.user["gid"]
        try:
            if directory:
                self.fs.mkdir(path, uid, gid, 4096, 0o40700)
            elif not self.fs.mkfile(path, uid, gid, 0, 0o100600):
                return "No space left on device"
        except PermissionDenied:
            return "Permission denied"
        except OSError as err:
            return err.strerror or "No space left on device"
        return None


commands["/usr/bin/mktemp"] = Command_mktemp
commands["mktemp"] = Command_mktemp
