# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: chattr must take several changes in one call, with or without -R,
# ABOUTME: and report what e2fsprogs reports.

from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase

USAGE = (
    b"Usage: chattr [-RVf] [-+=aAcCdDeijPsStTuFx] [-p project] [-v version] files...\n"
)


class ChattrTests(ShellSessionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._run("touch /tmp/f")

    def test_accepted_changes_are_silent(self) -> None:
        for arguments in (
            "-i /tmp/f",
            "-i -a /tmp/f",
            "-R -ai /tmp",
            "-iauR /tmp /tmp/f",
            "+i -a /tmp/f",
            "=e /tmp/f",
            "-v 3 /tmp/f",
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(self._run(f"chattr {arguments}; echo $?"), b"0\n")

    def test_every_missing_file_is_reported(self) -> None:
        self.assertEqual(
            self._run("chattr -i -a /no1 /tmp/f /no2; echo $?"),
            b"chattr: No such file or directory while trying to stat /no1\n"
            b"chattr: No such file or directory while trying to stat /no2\n1\n",
        )
        self.assertEqual(self._run("chattr -f -i /no1; echo $?"), b"1\n")
        self.assertEqual(self._run("chattr -i /no1 2>/dev/null"), b"")

    def test_rejected_arguments(self) -> None:
        for arguments, message in (
            ("+i", USAGE),
            ("-z /tmp/f", USAGE),
            ("+R /tmp/f", USAGE),
            ("-v x /tmp/f", USAGE),
            ("/tmp/f", b"Must use '-v', =, - or +\n"),
            ("+i -i /tmp/f", b"Can't both set and unset same flag.\n"),
            ("=i +i /tmp/f", b"= is incompatible with - and +\n"),
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(
                    self._run(f"chattr {arguments}; echo $?"), message + b"1\n"
                )

    def test_files_that_refuse_it(self) -> None:
        self.assertEqual(
            self._run("chattr +i /proc/version"),
            b"chattr: Operation not supported while reading flags on /proc/version\n",
        )
        self.proto.cmdstack[0].user["uid"] = 1000
        self.assertIn(
            b"chattr: Operation not permitted while setting flags on /etc/passwd\n",
            self._run("chattr -i /etc/passwd"),
        )
