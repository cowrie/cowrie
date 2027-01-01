# SPDX-FileCopyrightText: 2027 sewmo
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for stat: the default output for each type of file, and the
# ABOUTME: messages of GNU coreutils.

from __future__ import annotations

import os
import time
from unittest import mock

from cowrie.shell import fs
from cowrie.test.shell_session import ShellSessionTestCase

WHEN = 1714731630.5
TIMES = "".join(
    f"{name}: 2024-05-03 10:20:30.500000000 +0000\n"
    for name in ("Access", "Modify", "Change", " Birth")
)
ROOT = "Uid: (    0/    root)   Gid: (    0/    root)"


class ShellStatTests(ShellSessionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.addCleanup(time.tzset)
        # A host that is not in UTC, which the output must not show
        timezone = mock.patch.dict(os.environ, {"TZ": "HOST-3"})
        timezone.start()
        self.addCleanup(timezone.stop)
        time.tzset()

        self._run("mkdir /tmp/st; cd /tmp/st")
        for name, kind, gid, size, mode, target in (
            ("file", fs.T_FILE, 0, 6, 0o100644, None),
            ("empty", fs.T_FILE, 0, 0, 0o100644, None),
            ("dir", fs.T_DIR, 0, 4096, 0o40755, None),
            ("sticky", fs.T_DIR, 0, 4096, 0o41777, None),
            ("fifo", fs.T_FIFO, 0, 0, 0o10644, None),
            ("link", fs.T_LINK, 0, 4, 0o120777, "/tmp/st/file"),
            ("dirlink", fs.T_LINK, 0, 3, 0o120777, "/tmp/st/dir"),
            ("broken", fs.T_LINK, 0, 4, 0o120777, "nope"),
            ("suid", fs.T_FILE, 0, 6, 0o104755, None),
            ("shadow", fs.T_FILE, 42, 474, 0o100640, None),
            ("nobits", fs.T_FILE, 0, 6, 0o644, None),
            ("unknown", fs.T_FILE, 54321, 6, 0o100644, None),
        ):
            self.proto.fs.link_entry(
                [name, kind, 0, gid, size, mode, WHEN, [], target, None], "/tmp/st"
            )

    def _stat(self, line: str) -> tuple[str, str]:
        """What line prints, and its exit status."""
        self.tr.clear()
        self.proto.lineReceived(f'{line}; echo "rc=$?"'.encode())
        output, _, rest = self.tr.value().decode().rpartition("rc=")
        return output, rest.partition("\n")[0]

    def test_default_output(self) -> None:
        # The layout is that of GNU stat 9.1 on Debian 12
        for name, shown, size, kind, access in (
            ("file", "file", 6, "regular file", f"(0644/-rw-r--r--)  {ROOT}"),
            ("empty", "empty", 0, "regular empty file", f"(0644/-rw-r--r--)  {ROOT}"),
            ("dir", "dir", 4096, "directory", f"(0755/drwxr-xr-x)  {ROOT}"),
            ("sticky", "sticky", 4096, "directory", f"(1777/drwxrwxrwt)  {ROOT}"),
            ("fifo", "fifo", 0, "fifo", f"(0644/prw-r--r--)  {ROOT}"),
            (
                "link",
                "link -> /tmp/st/file",
                4,
                "symbolic link",
                f"(0777/lrwxrwxrwx)  {ROOT}",
            ),
            (
                "broken",
                "broken -> nope",
                4,
                "symbolic link",
                f"(0777/lrwxrwxrwx)  {ROOT}",
            ),
            ("dirlink/", "dirlink/", 4096, "directory", f"(0755/drwxr-xr-x)  {ROOT}"),
            ("suid", "suid", 6, "regular file", f"(4755/-rwsr-xr-x)  {ROOT}"),
            (
                "shadow",
                "shadow",
                474,
                "regular file",
                "(0640/-rw-r-----)  Uid: (    0/    root)   Gid: (   42/  shadow)",
            ),
            ("nobits", "nobits", 6, "regular file", f"(0644/-rw-r--r--)  {ROOT}"),
            (
                "unknown",
                "unknown",
                6,
                "regular file",
                "(0644/-rw-r--r--)  Uid: (    0/    root)   Gid: (54321/ UNKNOWN)",
            ),
        ):
            with self.subTest(name=name):
                output, status = self._stat(f"stat {name}")
                lines = output.splitlines(keepends=True)
                self.assertEqual(status, "0")
                self.assertEqual(lines[0], f"  File: {shown}\n")
                self.assertRegex(
                    lines[1],
                    rf"^  Size: {size:<10}\tBlocks: \d+ +IO Block: 4096   {kind}\n$",
                )
                self.assertRegex(
                    lines[2], r"^Device: \d+,\d+\tInode: (?=.{10}  L)\d+ +Links: \d+\n$"
                )
                self.assertEqual(lines[3], f"Access: {access}\n")
                self.assertEqual("".join(lines[4:]), TIMES)

    def test_names_are_not_quoted(self) -> None:
        # GNU stat 9.1 prints them as they are; later versions quote them
        self._run("touch 'a b' \"it's\"")
        for argument, name in (("'a b'", "a b"), ('"it\'s"', "it's")):
            with self.subTest(name=name):
                output, status = self._stat(f"stat {argument}")
                self.assertEqual(output.partition("\n")[0], f"  File: {name}")
                self.assertEqual(status, "0")

    def test_entries_of_the_bundled_filesystem(self) -> None:
        for path, expected in (
            ("/", "directory"),
            ("/bin", "  File: /bin -> usr/bin\n"),
            ("/bin/stat", "regular file"),
            ("/dev/null", "character special file"),
            ("/etc/shadow", "Gid: (   42/  shadow)"),
        ):
            with self.subTest(path=path):
                output, status = self._stat(f"/usr/bin/stat {path}")
                self.assertIn(expected, output)
                self.assertEqual(status, "0")

    def test_format(self) -> None:
        for line, expected in (
            ("stat -c %s file", "6\n"),
            ("stat -c '%a %A %F' suid", "4755 -rwsr-xr-x regular file\n"),
            ("stat -c '%g %G' shadow", "42 shadow\n"),
            ("stat -c '%%s %Q abc%' file", "%s ? abc%\n"),
            ("stat -c '%h %b' dir file link", "2 8\n1 8\n1 0\n"),
            ("stat -c %i /", "2\n"),
            ("stat -c '%d %D' / /proc", "65025 fe01\n23 17\n"),
            ("stat -c '%t %T' /dev/null file", "1 3\n0 0\n"),
            ("stat -c '%s %b' /", "4096 8\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._stat(line), (expected, "0"))

    def test_errors(self) -> None:
        missing = "No such file or directory"
        for line, expected in (
            (
                "stat",
                "stat: missing operand\nTry 'stat --help' for more information.\n",
            ),
            ("stat nope", f"stat: cannot statx 'nope': {missing}\n"),
            ("stat ''", f"stat: cannot statx '': {missing}\n"),
            ("stat 'a b'", f"stat: cannot statx 'a b': {missing}\n"),
            ("stat nope/x", f"stat: cannot statx 'nope/x': {missing}\n"),
            ("stat broken/", f"stat: cannot statx 'broken/': {missing}\n"),
            ("stat file/x", "stat: cannot statx 'file/x': Not a directory\n"),
            ("stat file/", "stat: cannot statx 'file/': Not a directory\n"),
            ("stat link/", "stat: cannot statx 'link/': Not a directory\n"),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._stat(line), (expected, "1"))

    def test_goes_on_after_an_error(self) -> None:
        output, status = self._stat("stat nope empty")
        self.assertTrue(
            output.startswith(
                "stat: cannot statx 'nope': No such file or directory\n  File: empty\n"
            )
        )
        self.assertEqual(status, "1")

    def test_symlink_loop_reports_eloop_without_crashing(self) -> None:
        self.proto.fs.link_entry(
            ["loopa", fs.T_LINK, 0, 0, 5, 0o120777, WHEN, [], "/tmp/st/loopb", None],
            "/tmp/st",
        )
        self.proto.fs.link_entry(
            ["loopb", fs.T_LINK, 0, 0, 5, 0o120777, WHEN, [], "/tmp/st/loopa", None],
            "/tmp/st",
        )
        self.assertEqual(
            self._stat("stat loopa/"),
            ("stat: cannot statx 'loopa/': Too many levels of symbolic links\n", "1"),
        )
        self.assertEqual(
            self._stat("stat -L loopa"),
            ("stat: cannot statx 'loopa': Too many levels of symbolic links\n", "1"),
        )

    def test_dereference_and_help_version_and_long_errors(self) -> None:
        output, status = self._stat("stat -L link")
        self.assertEqual(status, "0")
        self.assertIn("regular file", output)
        self.assertIn("Size: 6", output)

        help_out, help_rc = self._stat("stat --help")
        self.assertEqual(help_rc, "0")
        self.assertTrue(help_out.startswith("Usage: stat [OPTION]... FILE...\n"))

        ver_out, ver_rc = self._stat("stat --version")
        self.assertEqual(ver_rc, "0")
        self.assertTrue(ver_out.startswith("stat (GNU coreutils) "))

        self.assertEqual(
            self._stat("stat --bogus"),
            (
                "stat: unrecognized option '--bogus'\n"
                "Try 'stat --help' for more information.\n",
                "1",
            ),
        )
        self.assertEqual(
            self._stat("stat --format"),
            (
                "stat: option '--format' requires an argument\n"
                "Try 'stat --help' for more information.\n",
                "1",
            ),
        )

    def test_dotdot_and_literal_tilde_are_not_collapsed_lexically(self) -> None:
        self.assertEqual(
            self._stat("stat /tmp/st/file/.."),
            ("stat: cannot statx '/tmp/st/file/..': Not a directory\n", "1"),
        )
        self.assertEqual(
            self._stat("stat /tmp/st/nope/.."),
            ("stat: cannot statx '/tmp/st/nope/..': No such file or directory\n", "1"),
        )
        self._run("touch /root/tilde_target")
        self.assertEqual(
            self._stat("stat '~/tilde_target'"),
            ("stat: cannot statx '~/tilde_target': No such file or directory\n", "1"),
        )

    def test_canonical_inode_and_format_widths_and_specifiers(self) -> None:
        inodes, status = self._stat("stat -c %i /bin/stat /usr/bin/stat")
        self.assertEqual(status, "0")
        first, second = inodes.splitlines()
        self.assertEqual(first, second)

        self.assertEqual(
            self._stat("stat -c '%04a|%-6s|%N' file"),
            ("0644|6     |file\n", "0"),
        )
        self.assertEqual(
            self._stat("stat -c '%N' link"),
            ("link -> /tmp/st/file\n", "0"),
        )
        self.assertEqual(
            self._stat("stat -c '%Hd,%Ld %Hr,%Lr' /dev/null"),
            ("0,6 1,3\n", "0"),
        )
