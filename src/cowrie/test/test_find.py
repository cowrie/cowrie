# ABOUTME: Tests for the find command (cowrie/commands/find.py).
# ABOUTME: Covers symlink handling, which must list links without following them,
# ABOUTME: and start points, which are printed as typed, as GNU findutils 4.9.0 does.
# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport
from cowrie.test.shell_session import ShellSessionTestCase

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellFindCommandTests(unittest.TestCase):
    """Test for cowrie/commands/find.py."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def test_find_does_not_descend_into_symlinked_directory(self) -> None:
        # /bin links to usr/bin, so following it would also find /bin/dash
        self.proto.lineReceived(b"find / -maxdepth 3 -name dash\n")
        self.assertEqual(self.tr.value(), b"/usr/bin/dash\n" + PROMPT)

    def test_find_lists_broken_symlink(self) -> None:
        # /proc/1/root has an empty target, which the filesystem treats as broken
        self.proto.lineReceived(b"find /proc/1 -maxdepth 1 -name root\n")
        self.assertEqual(self.tr.value(), b"/proc/1/root\n" + PROMPT)

    def test_find_type_d_does_not_match_symlink_to_directory(self) -> None:
        # /bin is a link to usr/bin
        self.proto.lineReceived(b"find / -maxdepth 1 -type d -name bin\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_find_type_f_does_not_match_symlink_to_file(self) -> None:
        # /proc/1/exe is a link to usr/bin/dash
        self.proto.lineReceived(b"find /proc/1 -maxdepth 1 -type f -name exe\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_find_whole_filesystem_finishes(self) -> None:
        # following the relative links under /sys never finishes
        self.proto.lineReceived(b"find / -name compose.yaml\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_find_resolves_paths_once_per_start_point(self) -> None:
        # find runs in the reactor thread, so a walk that looks up every
        # entry's path from / again stalls all sessions for over a second
        with mock.patch.object(
            self.proto.fs, "getfile", wraps=self.proto.fs.getfile
        ) as getfile:
            self.proto.lineReceived(b"find / -name compose.yaml\n")
        self.assertEqual(self.tr.value(), PROMPT)
        self.assertLess(getfile.call_count, 10)

    def test_find_follows_symlink_given_as_start_path(self) -> None:
        # /bin is a link to usr/bin
        self.proto.lineReceived(b"find /bin -maxdepth 1 -name dash\n")
        self.assertEqual(self.tr.value(), b"/bin/dash\n" + PROMPT)


class ShellFindStartPointTests(ShellSessionTestCase):
    """The start points of find, in a small tree below /tmp/tree."""

    def setUp(self) -> None:
        super().setUp()
        self._run("mkdir -p /tmp/tree/a /tmp/tree/b")
        self._run("touch /tmp/tree/a/x.sh /tmp/tree/b/y.sh")
        self._run("cd /tmp/tree")

    def _find(self, args: str) -> bytes:
        """What find prints with these arguments, then its exit status."""
        return self._run(f"find {args}; echo $?").replace(
            b"root@unitTest:/tmp/tree# ", b""
        )

    def test_paths_start_with_the_start_point_as_typed(self) -> None:
        for start, printed in (
            ("a", b"a\na/x.sh\n"),
            ("a/", b"a/\na/x.sh\n"),
            ("./a", b"./a\n./a/x.sh\n"),
            ("../tree/a", b"../tree/a\n../tree/a/x.sh\n"),
            ("/tmp/tree/a", b"/tmp/tree/a\n/tmp/tree/a/x.sh\n"),
            ("a/x.sh", b"a/x.sh\n"),
            (".. -maxdepth 1 -name tree", b"../tree\n"),
        ):
            with self.subTest(start=start):
                self.assertEqual(self._find(start), printed + b"0\n")

    def test_without_a_start_point_paths_start_with_a_dot(self) -> None:
        tree = b".\n./a\n./a/x.sh\n./b\n./b/y.sh\n0\n"
        self.assertEqual(self._find(""), tree)
        self.assertEqual(self._find("."), tree)
        self.assertEqual(self._find("-name x.sh"), b"./a/x.sh\n0\n")

    def test_name_matches_a_start_point_with_a_trailing_slash(self) -> None:
        self.assertEqual(self._find("a/ -name a"), b"a/\n0\n")

    def test_relative_start_point_that_is_a_symlink(self) -> None:
        # /bin is a link to usr/bin
        self.assertEqual(
            self._find("../../bin -maxdepth 1 -name dash"), b"../../bin/dash\n0\n"
        )

    def test_several_start_points(self) -> None:
        self.assertEqual(self._find("a b"), b"a\na/x.sh\nb\nb/y.sh\n0\n")
        self.assertEqual(self._find(". a -name x.sh"), b"./a/x.sh\na/x.sh\n0\n")

    def test_missing_start_point_is_reported_and_the_rest_searched(self) -> None:
        self.assertEqual(
            self._find("a nope b -name '*.sh'"),
            b"a/x.sh\nfind: 'nope': No such file or directory\nb/y.sh\n1\n",
        )
        self.assertEqual(self._find('""'), b"find: '': No such file or directory\n1\n")

    def test_start_point_after_the_expression_is_refused(self) -> None:
        self.assertEqual(
            self._find("-name x.sh nope"),
            b"find: paths must precede expression: `nope'\n1\n",
        )
        self.assertEqual(
            self._find(". -name a b"),
            b"find: paths must precede expression: `b'\n"
            b"find: possible unquoted pattern after predicate `-name'?\n"
            b"1\n",
        )

    def test_argument_errors_exit_with_status_1(self) -> None:
        for args in ("-name", "-type", "-type x", "-maxdepth", "-maxdepth x", "-x"):
            with self.subTest(args=args):
                self.assertTrue(self._find(args).endswith(b"\n1\n"))

    def test_many_start_points_stop_at_the_cpu_limit_of_a_line(self) -> None:
        with mock.patch("cowrie.commands.find.MAX_SECONDS_PER_TURN", 0.001):
            printed = self._find("/ / / -name dash")
        self.assertEqual(printed.count(b"/usr/bin/dash\n"), 1)
        self.assertTrue(printed.endswith(b"\n1\n"))
