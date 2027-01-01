# SPDX-FileCopyrightText: 2026 Dhyey Patel
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the `groups` command, checked against GNU coreutils
# ABOUTME: groups: named users, unknown users, and option errors.

from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase

TRY_HELP = b"Try 'groups --help' for more information.\n"
# phil is listed as a member of these groups in the bundled /etc/group.
PHIL_GROUPS = b"phil cdrom floppy audio dip video plugdev"


class GroupsCommandTests(ShellSessionTestCase):
    def check(self, cases: dict[str, bytes]) -> None:
        for line, expected in cases.items():
            with self.subTest(line=line):
                self.assertEqual(self._run(f"{line}; echo $?"), expected)

    def test_session_user(self) -> None:
        self.check({"groups": b"root\n0\n"})

    def test_named_users(self) -> None:
        self.check(
            {
                "groups root": b"root : root\n0\n",
                "groups daemon": b"daemon : daemon\n0\n",
                "groups phil": b"phil : " + PHIL_GROUPS + b"\n0\n",
                "groups sync": b"sync : nogroup\n0\n",
                # Every named user is reported, in order.
                "groups root daemon": b"root : root\ndaemon : daemon\n0\n",
            }
        )

    def test_unknown_user(self) -> None:
        self.check(
            {
                "groups nosuchuser": b"groups: 'nosuchuser': no such user\n1\n",
                # The other users are still reported.
                "groups root nosuchuser daemon": (
                    b"root : root\n"
                    b"groups: 'nosuchuser': no such user\n"
                    b"daemon : daemon\n1\n"
                ),
                # A number is a user name here, not a UID.
                "groups 0": b"groups: '0': no such user\n1\n",
                "groups -- -h": b"groups: '-h': no such user\n1\n",
            }
        )

    def test_bad_options(self) -> None:
        self.check(
            {
                # groups has no short options.
                "groups -h": b"groups: invalid option -- 'h'\n" + TRY_HELP + b"1\n",
                "groups -v": b"groups: invalid option -- 'v'\n" + TRY_HELP + b"1\n",
                "groups --bogus": (
                    b"groups: unrecognized option '--bogus'\n" + TRY_HELP + b"1\n"
                ),
                "groups --help=x": (
                    b"groups: option '--help' doesn't allow an argument\n"
                    + TRY_HELP
                    + b"1\n"
                ),
            }
        )

    def test_help_and_version(self) -> None:
        help_text = self._run("groups --help; echo $?")
        self.assertTrue(
            help_text.startswith(b"Usage: groups [OPTION]... [USERNAME]...\n")
        )
        self.assertTrue(help_text.endswith(b"0\n"))
        # Long options may be abbreviated, as getopt_long allows.
        self.assertEqual(self._run("groups --he; echo $?"), help_text)
        self.assertTrue(
            self._run("groups --version; echo $?").startswith(
                b"groups (GNU coreutils) "
            )
        )

    def test_membership_is_exact(self) -> None:
        # The session's own /etc/passwd and /etc/group are read. A user
        # is a member of the groups that list the name exactly: phil is
        # not in phil2's group or in a group that lists phil2.
        self._run(
            "printf 'root:x:0:0:root:/root:/bin/bash\\n"
            "phil:x:1000:1000::/home/phil:/bin/bash\\n' > /etc/passwd"
        )
        self._run(
            "printf 'root:x:0:\\nphil:x:1000:\\nphil2:x:1001:phil2\\n"
            "sudo:x:27:phil2\\ndip:x:30:phil\\n' > /etc/group"
        )
        self.assertEqual(self._run("groups phil; echo $?"), b"phil : phil dip\n0\n")

    def test_primary_group_without_a_name(self) -> None:
        # An account whose primary group has no /etc/group entry prints
        # the group number after reporting the missing name, with exit 1,
        # as coreutils groups does.
        self._run("echo 'svc:x:1500:1500::/home/svc:/bin/sh' > /etc/passwd")
        self.assertEqual(
            self._run("groups svc; echo $?"),
            b"groups: cannot find name for group ID 1500\nsvc : 1500\n1\n",
        )
