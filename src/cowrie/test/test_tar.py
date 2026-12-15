# SPDX-FileCopyrightText: 2026 sushilbelekar
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests the tar command's extraction into the honeypot filesystem.
# ABOUTME: Guards mode bits, existing-directory handling, error paths, and handle closing.

from __future__ import annotations

import io
import os
import stat
import tarfile
import tempfile
import unittest

from cowrie.shell import fs
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"


class TarTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()
        self.tmpdir = tempfile.mkdtemp()
        self.tarpath = os.path.join(self.tmpdir, "payload.tar")
        self.prompt = b"root@unitTest:~# "

    def tearDown(self) -> None:
        self.proto.connectionLost()
        if os.path.exists(self.tarpath):
            os.remove(self.tarpath)
        os.rmdir(self.tmpdir)

    def _register_tar(self, entries: list[tuple[str, bytes, int, bytes]]) -> None:
        with tarfile.open(self.tarpath, "w") as tf:
            for name, kind, mode, data in entries:
                ti = tarfile.TarInfo(name)
                ti.type = kind
                ti.mode = mode
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data) if kind == tarfile.REGTYPE else None)
        self.proto.fs.mkfile("/root/payload.tar", 0, 0, 0, stat.S_IFREG | 0o644)
        self.proto.fs.update_realfile(
            self.proto.fs.getfile("/root/payload.tar"), self.tarpath
        )

    def test_extracted_modes_preserve_file_type_bits(self) -> None:
        self._register_tar(
            [
                ("explicit/", tarfile.DIRTYPE, 0o750, b""),
                ("implicit/nested/run.sh", tarfile.REGTYPE, 0o755, b"#!/bin/sh\n"),
            ]
        )
        self.proto.lineReceived(b"tar xf payload.tar; echo rc=$?\n")
        self.assertIn(b"rc=0", self.tr.value())

        explicit = self.proto.fs.getfile("/root/explicit")
        assert explicit is not None
        self.assertEqual(explicit[fs.A_TYPE], fs.T_DIR)
        self.assertEqual(stat.filemode(explicit[fs.A_MODE]), "drwxr-x---")

        implicit = self.proto.fs.getfile("/root/implicit")
        assert implicit is not None
        self.assertEqual(implicit[fs.A_TYPE], fs.T_DIR)
        self.assertEqual(stat.filemode(implicit[fs.A_MODE]), "drwxr-xr-x")

        script = self.proto.fs.getfile("/root/implicit/nested/run.sh")
        assert script is not None
        self.assertEqual(script[fs.A_TYPE], fs.T_FILE)
        self.assertEqual(stat.filemode(script[fs.A_MODE]), "-rwxr-xr-x")

    def test_dot_and_existing_directories_do_not_duplicate_or_crash(self) -> None:
        self._register_tar(
            [
                ("./", tarfile.DIRTYPE, 0o755, b""),
                ("./sub/", tarfile.DIRTYPE, 0o755, b""),
                ("./sub/file.txt", tarfile.REGTYPE, 0o644, b"hello"),
            ]
        )
        self.proto.lineReceived(b"tar xf payload.tar\n")
        self.proto.lineReceived(b"tar xf payload.tar\n")

        root_names = [e[fs.A_NAME] for e in self.proto.fs.get_path("/")]
        self.assertEqual(root_names.count("root"), 1)
        sub_names = [e[fs.A_NAME] for e in self.proto.fs.get_path("/root")]
        self.assertEqual(sub_names.count("sub"), 1)

        self.tr.clear()
        self.proto.lineReceived(b"cd /; tar xf /root/payload.tar; echo rc=$?\n")
        self.assertIn(b"rc=0", self.tr.value())
        self.assertTrue(self.proto.fs.isfile("/sub/file.txt"))

    def test_nested_directory_without_parent_entry_succeeds(self) -> None:
        self._register_tar(
            [
                ("a/b/c/", tarfile.DIRTYPE, 0o755, b""),
            ]
        )
        self.proto.lineReceived(b"tar xf payload.tar; echo rc=$?\n")
        self.assertIn(b"rc=0", self.tr.value())
        self.assertTrue(self.proto.fs.isdir("/root/a/b/c"))

    def test_directory_entry_replaces_an_existing_file(self) -> None:
        """GNU tar removes a file that stands where the archive has a
        directory, and extracts into the directory."""
        self.proto.fs.mkfile("/root/blocker", 0, 0, 3, stat.S_IFREG | 0o644)
        self._register_tar(
            [
                ("blocker/", tarfile.DIRTYPE, 0o755, b""),
                ("blocker/inside.txt", tarfile.REGTYPE, 0o644, b"x"),
            ]
        )
        self.proto.lineReceived(b"tar xf payload.tar; echo rc=$?\n")
        out = self.tr.value()
        self.assertNotIn(b"tar: ", out)
        self.assertIn(b"rc=0", out)
        self.assertTrue(self.proto.fs.isdir("/root/blocker"))
        self.assertTrue(self.proto.fs.isfile("/root/blocker/inside.txt"))

    def test_file_entry_replaces_an_empty_directory(self) -> None:
        self.proto.fs.mkdir("/root/plain", 0, 0, 4096, stat.S_IFDIR | 0o755)
        self._register_tar([("plain", tarfile.REGTYPE, 0o644, b"hi")])
        self.proto.lineReceived(b"tar xf payload.tar; echo rc=$?\n")
        self.assertIn(b"rc=0", self.tr.value())
        self.assertTrue(self.proto.fs.isfile("/root/plain"))

    def test_file_entry_over_a_non_empty_directory_fails(self) -> None:
        self.proto.fs.mkdir("/root/plain", 0, 0, 4096, stat.S_IFDIR | 0o755)
        self.proto.fs.mkfile("/root/plain/keep", 0, 0, 0, stat.S_IFREG | 0o644)
        self._register_tar([("plain", tarfile.REGTYPE, 0o644, b"hi")])
        self.proto.lineReceived(b"tar xf payload.tar; echo rc=$?\n")
        self.assertEqual(
            self.tr.value(),
            b"tar: plain: Cannot open: File exists\n"
            b"tar: Exiting with failure status due to previous errors\n"
            b"rc=2\n" + self.prompt,
        )
        self.assertTrue(self.proto.fs.isfile("/root/plain/keep"))

    def test_file_under_an_existing_file_fails(self) -> None:
        self.proto.fs.mkfile("/root/blocker", 0, 0, 3, stat.S_IFREG | 0o644)
        self._register_tar([("blocker/inside.txt", tarfile.REGTYPE, 0o644, b"x")])
        self.proto.lineReceived(b"tar xf payload.tar; echo rc=$?\n")
        self.assertEqual(
            self.tr.value(),
            b"tar: blocker/inside.txt: Cannot open: Not a directory\n"
            b"tar: Exiting with failure status due to previous errors\n"
            b"rc=2\n" + self.prompt,
        )
        self.assertTrue(self.proto.fs.isfile("/root/blocker"))

    def test_truncated_compressed_archive_does_not_crash(self) -> None:
        with tarfile.open(self.tarpath, "w:gz") as tf:
            ti = tarfile.TarInfo("hello.txt")
            data = b"hello world" * 100
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        with open(self.tarpath, "rb") as fp:
            raw = fp.read()
        with open(self.tarpath, "wb") as fp:
            fp.write(raw[: len(raw) // 2])
        self.proto.fs.mkfile("/root/payload.tar", 0, 0, 0, stat.S_IFREG | 0o644)
        self.proto.fs.update_realfile(
            self.proto.fs.getfile("/root/payload.tar"), self.tarpath
        )
        self.proto.lineReceived(b"tar xzf payload.tar; echo rc=$?\n")
        out = self.tr.value()
        self.assertIn(b"tar: this does not look like a tar archive", out)
        self.assertIn(b"rc=2", out)

    def test_archive_file_handle_is_closed_after_extraction(self) -> None:
        self._register_tar([("ok.txt", tarfile.REGTYPE, 0o644, b"ok")])
        self.proto.lineReceived(b"tar xf payload.tar\n")
        os.remove(self.tarpath)
        self.assertFalse(os.path.exists(self.tarpath))
