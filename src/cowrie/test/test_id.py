# SPDX-FileCopyrightText: 2026 Abolfazl Ranjbaran
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the `id` command, checked against GNU coreutils id: the
# ABOUTME: -u/-g/-G/-n/-r/-z options, named users, and option errors.

from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

ROOT_ID = b"uid=0(root) gid=0(root) groups=0(root)\n"
# phil is listed as a member of these groups in the bundled /etc/group.
PHIL_ID = (
    b"uid=1000(phil) gid=1000(phil) groups=1000(phil),24(cdrom),25(floppy),"
    b"29(audio),30(dip),44(video),46(plugdev)\n"
)
TRY_HELP = b"Try 'id --help' for more information.\n"


def run_lines(*lines: bytes) -> bytes:
    """Run ``lines`` in a fresh root session; return what the last one
    printed, followed by its exit status as ``rc=N``."""
    proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
    transport = FakeTransport("", "31337")
    proto.makeConnection(transport)
    try:
        for line in lines[:-1]:
            proto.lineReceived(line)
        transport.clear()
        proto.lineReceived(lines[-1] + b"; echo rc=$?")
        output: bytes = transport.value()
    finally:
        proto.connectionLost()
    # Drop the prompt that follows the "rc=N" line.
    return output.rsplit(b"\n", 1)[0]


def run_id(args: bytes) -> bytes:
    return run_lines(b"id " + args)


class IdCommandTests(unittest.TestCase):
    def assert_outputs(self, cases: dict[bytes, bytes]) -> None:
        for args, expected in cases.items():
            with self.subTest(args=args):
                self.assertEqual(run_id(args), expected)

    def test_default_format(self) -> None:
        self.assert_outputs(
            {
                b"": ROOT_ID + b"rc=0",
                b"-a": ROOT_ID + b"rc=0",
                b"root": ROOT_ID + b"rc=0",
            }
        )

    def test_single_ids(self) -> None:
        # The checks bots run right after logging in.
        self.assert_outputs(
            {
                b"-u": b"0\nrc=0",
                b"-g": b"0\nrc=0",
                b"-G": b"0\nrc=0",
                b"-un": b"root\nrc=0",
                b"-u -n": b"root\nrc=0",
                b"-gn": b"root\nrc=0",
                b"-Gn": b"root\nrc=0",
                b"-ur": b"0\nrc=0",
                b"-urn": b"root\nrc=0",
                b"--user": b"0\nrc=0",
                b"--name --user": b"root\nrc=0",
                b"--groups": b"0\nrc=0",
            }
        )

    def test_long_options_may_be_abbreviated(self) -> None:
        self.assert_outputs(
            {
                b"--us": b"0\nrc=0",
                b"--gr": b"id: option '--gr' is ambiguous; possibilities: "
                b"'--group' '--groups'\n" + TRY_HELP + b"rc=1",
            }
        )

    def test_zero_delimits_entries_with_nul(self) -> None:
        self.assert_outputs(
            {
                b"-uz": b"0\x00rc=0",
                b"-Gnz": b"root\x00rc=0",
                b"-uz root daemon": b"0\x001\x00rc=0",
                # Several users' NUL-delimited group lists are separated by
                # an empty entry.
                b"-Gz root daemon": b"0\x00\x001\x00\x00rc=0",
            }
        )

    def test_named_users(self) -> None:
        self.assert_outputs(
            {
                b"daemon": b"uid=1(daemon) gid=1(daemon) groups=1(daemon)\nrc=0",
                b"phil": PHIL_ID + b"rc=0",
                b"-Gn phil": b"phil cdrom floppy audio dip video plugdev\nrc=0",
                b"-G phil": b"1000 24 25 29 30 44 46\nrc=0",
                b"sync": b"uid=4(sync) gid=65534(nogroup) groups=65534(nogroup)\nrc=0",
                # A number that is not a user name is taken as a UID.
                b"-un 1": b"daemon\nrc=0",
                b"-u root daemon": b"0\n1\nrc=0",
            }
        )

    def test_unknown_user(self) -> None:
        self.assert_outputs(
            {
                b"nosuchuser": b"id: 'nosuchuser': no such user\nrc=1",
                # The other users are still reported.
                b"-u root nosuch daemon": b"0\nid: 'nosuch': no such user\n1\nrc=1",
                b"-- -u": b"id: '-u': no such user\nrc=1",
            }
        )

    def test_conflicting_options(self) -> None:
        self.assert_outputs(
            {
                b"-ug": b'id: cannot print "only" of more than one choice\nrc=1',
                b"-gG": b'id: cannot print "only" of more than one choice\nrc=1',
                b"-n": b"id: printing only names or real IDs requires -u, -g, or -G\nrc=1",
                b"-r": b"id: printing only names or real IDs requires -u, -g, or -G\nrc=1",
                b"-nz": b"id: printing only names or real IDs requires -u, -g, or -G\nrc=1",
                b"-z": b"id: option --zero not permitted in default format\nrc=1",
                b"-Z": b"id: --context (-Z) works only on an SELinux-enabled kernel\nrc=1",
                b"-uZ": b"id: --context (-Z) works only on an SELinux-enabled kernel\nrc=1",
            }
        )

    def test_bad_options(self) -> None:
        self.assert_outputs(
            {
                b"-x": b"id: invalid option -- 'x'\n" + TRY_HELP + b"rc=1",
                b"-ux": b"id: invalid option -- 'x'\n" + TRY_HELP + b"rc=1",
                b"--bogus": b"id: unrecognized option '--bogus'\n" + TRY_HELP + b"rc=1",
                b"--user=root": b"id: option '--user' doesn't allow an argument\n"
                + TRY_HELP
                + b"rc=1",
            }
        )

    def test_help_and_version(self) -> None:
        help_text = run_id(b"--help")
        self.assertTrue(help_text.startswith(b"Usage: id [OPTION]... [USER]...\n"))
        self.assertTrue(help_text.endswith(b"rc=0"))
        self.assertTrue(run_id(b"--version").startswith(b"id (GNU coreutils) "))
        # getopt acts on --help where it appears: a bad option after it is
        # never read, a conflict is never checked.
        self.assertEqual(run_id(b"--help -x"), help_text)
        self.assertEqual(run_id(b"-ug --help"), help_text)

    def test_account_added_to_etc_passwd(self) -> None:
        # The session's own /etc/passwd and /etc/group are read, so an
        # account the attacker adds is found. As in coreutils, the name
        # printed for a UID is the first account with that UID.
        add = (
            b"printf 'root:x:0:0:root:/root:/bin/bash\\n"
            b"backdoor:x:0:0::/root:/bin/sh\\n' > /etc/passwd"
        )
        self.assertEqual(run_lines(add, b"id backdoor"), ROOT_ID + b"rc=0")
        add = b"echo 'svc:x:1500:1500::/home/svc:/bin/sh' > /etc/passwd"
        self.assertEqual(
            run_lines(add, b"id svc"), b"uid=1500(svc) gid=1500 groups=1500\nrc=0"
        )
        self.assertEqual(
            run_lines(add, b"id -gn svc"),
            b"id: cannot find name for group ID 1500\n1500\nrc=1",
        )


if __name__ == "__main__":
    unittest.main()
