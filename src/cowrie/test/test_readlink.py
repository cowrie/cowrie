# SPDX-FileCopyrightText: 2026 Ilie Nicu-Fabian
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for readlink: link targets, the canonical path of -f, -e and
# ABOUTME: -m, link loops, and the messages of GNU coreutils.

from __future__ import annotations

from cowrie.commands.readlink import HELP, MAX_LINKS, TRY_HELP, VERSION
from cowrie.shell import fs
from cowrie.test.shell_session import ShellSessionTestCase


class ShellReadlinkTests(ShellSessionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._run("mkdir /tmp/rl /tmp/rl/dir; touch /tmp/rl/file; cd /tmp/rl")
        for name, target in (
            ("link", "/tmp/rl/dir"),
            ("chain", "/tmp/rl/link"),
            ("broken", "/tmp/rl/nope"),
            ("empty", ""),
            ("loop1", "/tmp/rl/loop2"),
            ("loop2", "/tmp/rl/loop1"),
            # The path of these two gets longer each time around
            ("grow1", "/tmp/rl/grow2/x"),
            ("grow2", "/tmp/rl/grow1/x"),
        ):
            self.proto.fs.link_entry(
                [name, fs.T_LINK, 0, 0, 0, 0o777, 0, [], target, None], "/tmp/rl"
            )

    def _check(self, cases: dict[str, tuple[str, int]]) -> None:
        for line, (output, status) in cases.items():
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(f'{line}; echo "rc=$?"'.encode())
                self.assertEqual(
                    self.tr.value().decode().partition(f"rc={status}\n")[::2],
                    (output, "root@unitTest:/tmp/rl# "),
                )

    def test_prints_the_target(self) -> None:
        self._check(
            {
                "readlink link": ("/tmp/rl/dir\n", 0),
                "/usr/bin/readlink chain broken": ("/tmp/rl/link\n/tmp/rl/nope\n", 0),
                "readlink /bin": ("usr/bin\n", 0),
                "readlink -n link": ("/tmp/rl/dir", 0),
                "readlink -z link": ("/tmp/rl/dir\0", 0),
            }
        )

    def test_not_a_link_fails_silently(self) -> None:
        self._check(
            {
                "readlink file": ("", 1),
                "readlink nope": ("", 1),
                "readlink link/": ("", 1),
                "readlink empty": ("", 1),
                "readlink -f empty": ("", 1),
                "readlink link file broken": ("/tmp/rl/dir\n/tmp/rl/nope\n", 1),
            }
        )

    def test_verbose_says_why(self) -> None:
        self._check(
            {
                "readlink -v file": ("readlink: file: Invalid argument\n", 1),
                "readlink -v nope": ("readlink: nope: No such file or directory\n", 1),
                "readlink -v ''": ("readlink: '': No such file or directory\n", 1),
                "readlink -v file/x": ("readlink: file/x: Not a directory\n", 1),
                "readlink -v 'a b'": (
                    "readlink: 'a b': No such file or directory\n",
                    1,
                ),
                "readlink -v a:b": ("readlink: 'a:b': No such file or directory\n", 1),
                'readlink -v "a\'b"': (
                    'readlink: "a\'b": No such file or directory\n',
                    1,
                ),
                "readlink -v ă~b": ("readlink: ă~b: No such file or directory\n", 1),
                "readlink -vq file": ("", 1),
            }
        )

    def test_canonicalize(self) -> None:
        self._check(
            {
                "readlink -f chain": ("/tmp/rl/dir\n", 0),
                "readlink -f link/../file": ("/tmp/rl/file\n", 0),
                "readlink -f broken": ("/tmp/rl/nope\n", 0),
                "readlink -f nope/x": ("", 1),
                "readlink -f file/": ("", 1),
                "readlink -e broken": ("", 1),
                "readlink -e link": ("/tmp/rl/dir\n", 0),
                "readlink -m nope/x/../y": ("/tmp/rl/nope/y\n", 0),
            }
        )

    def test_canonicalizes_paths_of_the_bundled_filesystem(self) -> None:
        # /bin and awk are both links, stored without a leading slash
        self._check(
            {
                "readlink -f /bin/awk": ("/usr/bin/mawk\n", 0),
                "cd /bin; readlink -f .; cd /tmp/rl": ("/usr/bin\n", 0),
            }
        )

    def test_loop_is_an_error(self) -> None:
        message = "Too many levels of symbolic links\n"
        self._check(
            {
                "readlink loop1": ("/tmp/rl/loop2\n", 0),
                "readlink -f loop1": ("", 1),
                "readlink -fv loop1": (f"readlink: loop1: {message}", 1),
                "readlink -v loop1/x": (f"readlink: loop1/x: {message}", 1),
                "readlink -m loop1/x": ("/tmp/rl/loop1/x\n", 0),
            }
        )

    def test_loop_that_grows_ends(self) -> None:
        self._check(
            {
                "readlink -f grow1": ("", 1),
                "readlink -e grow1/y": ("", 1),
                "readlink grow1/y": ("", 1),
                "readlink -m grow1/y": (f"/tmp/rl/grow1{'/x' * MAX_LINKS}/y\n", 0),
            }
        )

    def test_no_newline_with_several_operands(self) -> None:
        self._check(
            {
                "readlink -n link broken": (
                    "readlink: ignoring --no-newline with multiple arguments\n"
                    "/tmp/rl/dir\n/tmp/rl/nope\n",
                    0,
                )
            }
        )

    def test_help_and_version(self) -> None:
        self._check({"readlink --help": (HELP, 0), "readlink --version": (VERSION, 0)})

    def test_usage_errors(self) -> None:
        self._check(
            {
                "readlink": (f"readlink: missing operand\n{TRY_HELP}", 1),
                "readlink -x link": (
                    f"readlink: invalid option -- 'x'\n{TRY_HELP}",
                    1,
                ),
                "readlink --bogus link": (
                    f"readlink: unrecognized option '--bogus'\n{TRY_HELP}",
                    1,
                ),
                "readlink --ver link": (
                    "readlink: option '--ver' is ambiguous; "
                    f"possibilities: '--verbose' '--version'\n{TRY_HELP}",
                    1,
                ),
                "readlink --zero=1 link": (
                    f"readlink: option '--zero' doesn't allow an argument\n{TRY_HELP}",
                    1,
                ),
            }
        )
