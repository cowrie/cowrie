# SPDX-FileCopyrightText: 2009-2011 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2025 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import gzip
import posixpath
import stat
import tarfile

from twisted.logger import Logger

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import A_REALFILE, PermissionDenied

commands = {}


class Command_tar(HoneyPotCommand):
    _log = Logger()

    def mkfullpath(self, path: str, f: tarfile.TarInfo) -> None:
        components, d = path.split("/"), []
        while len(components):
            d.append(components.pop(0))
            p = "/".join(d)
            if p and not self.fs.lexists(p):
                self.fs.mkdir(
                    p,
                    self.user["uid"],
                    self.user["gid"],
                    4096,
                    stat.S_IFDIR | 0o755,
                    f.mtime,
                )

    def _extract_entry(self, f: tarfile.TarInfo, dest: str) -> None:
        """Extract one tar member into the virtual filesystem without clobbering or crashing."""
        try:
            if f.isdir():
                if dest == "/":
                    return
                self.mkfullpath(posixpath.dirname(dest), f)
                if self.fs.lexists(dest) and not self.fs.isdir(dest):
                    # GNU tar removes what stands in the way of a directory.
                    self.fs.remove(dest)
                if not self.fs.lexists(dest):
                    self.fs.mkdir(
                        dest,
                        self.user["uid"],
                        self.user["gid"],
                        4096,
                        stat.S_IFDIR | stat.S_IMODE(f.mode),
                        f.mtime,
                    )
            elif f.isfile():
                if self.fs.isdir(dest):
                    # GNU tar replaces an empty directory, but not a full one.
                    if self.fs.listdir(dest):
                        self.errorWrite(f"tar: {f.name}: Cannot open: File exists\n")
                        self.exit_code = 2
                        return
                    self.fs.rmdir(dest)
                self.mkfullpath(posixpath.dirname(dest), f)
                self.fs.mkfile(
                    dest,
                    self.user["uid"],
                    self.user["gid"],
                    f.size,
                    stat.S_IFREG | stat.S_IMODE(f.mode),
                    f.mtime,
                )
            else:
                self._log.info("tar: skipping [{name}]", name=f.name)
        except (OSError, PermissionDenied) as e:
            reason = (
                e.strerror
                if isinstance(e, OSError) and e.strerror
                else "Permission denied"
            )
            action = "Cannot mkdir" if f.isdir() else "Cannot open"
            self.errorWrite(f"tar: {f.name}: {action}: {reason}\n")
            self.exit_code = 2

    def _invalid_archive(self) -> None:
        """Report a corrupt or non-tar input and set exit status 2."""
        self.errorWrite("tar: this does not look like a tar archive\n")
        self.errorWrite("tar: skipping to next header\n")
        self.errorWrite("tar: error exit delayed from previous errors\n")
        self.exit_code = 2

    def _unexpected_eof(self, gzipped: bool) -> None:
        """Report an archive that ends partway, as GNU tar does: with gzip's
        complaint first when gzip was reading it, and exit status 2."""
        if gzipped:
            self.errorWrite("\ngzip: stdin: unexpected end of file\n")
            self.errorWrite("tar: Unexpected EOF in archive\n")
        self.errorWrite("tar: Unexpected EOF in archive\n")
        self.errorWrite("tar: Error is not recoverable: exiting now\n")
        self.exit_code = 2

    def call(self) -> None:
        if len(self.args) < 2:
            self.errorWrite("tar: You must specify one of the `-Acdtrux' options\n")
            self.errorWrite("Try `tar --help' or `tar --usage' for more information.\n")
            self.exit_code = 2
            return

        filename = self.args[1]

        extract = False
        if "x" in self.args[0]:
            extract = True
        verbose = False
        if "v" in self.args[0]:
            verbose = True

        path = self.fs.resolve_path(filename, self.cwd)
        if not path or not self.protocol.fs.exists(path):
            self.errorWrite(
                f"tar: {filename}: Cannot open: No such file or directory\n"
            )
            self.errorWrite("tar: Error is not recoverable: exiting now\n")
            self.errorWrite("tar: Child returned status 2\n")
            self.errorWrite("tar: Error exit delayed from previous errors\n")
            self.exit_code = 2
            return

        hpf = self.fs.getfile(path)
        if not hpf or not hpf[A_REALFILE]:
            self._invalid_archive()
            return

        try:
            t = tarfile.open(hpf[A_REALFILE])
        except Exception:
            self._invalid_archive()
            return

        with t:
            try:
                for f in t:
                    dest = self.fs.resolve_path(f.name.strip("/"), self.cwd)
                    if verbose:
                        self.write(f"{f.name}\n")
                    if not extract or not len(dest):
                        continue
                    self._extract_entry(f, dest)
            except EOFError:
                self._unexpected_eof(isinstance(t.fileobj, gzip.GzipFile))
                return
            except (tarfile.TarError, OSError):
                self._invalid_archive()
                return
        if self.exit_code:
            self.errorWrite("tar: Exiting with failure status due to previous errors\n")


commands["/bin/tar"] = Command_tar
commands["tar"] = Command_tar
