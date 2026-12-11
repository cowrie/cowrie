# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests passwd reading the new password from a pipe and from the SSH exec channel.
# ABOUTME: Expected output and exit codes are those of passwd on Debian 12, as root and as a user.

from __future__ import annotations

import os
import tempfile
import unittest

from twisted.internet.protocol import connectionDone

from cowrie.insults import insults
from cowrie.shell import protocol
from cowrie.shell.session import SSHSessionForCowrieUser
from cowrie.test.eventcapture import CaptureSink, make_exec_transport
from cowrie.test.fake_server import FakeAvatar, FakeServer

_DOWNLOAD_DIR = tempfile.mkdtemp(prefix="cowrie_passwd_")
os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = _DOWNLOAD_DIR
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

insults.LoggingServerProtocol.downloadPath = _DOWNLOAD_DIR

PROMPTS = b"New password: Retype new password: "
UPDATED = PROMPTS + b"passwd: password updated successfully\n"
UNCHANGED = (
    b"passwd: Authentication token manipulation error\npasswd: password unchanged\n"
)


def drive(
    cmd: bytes,
    *chunks: bytes,
    eof: bool = False,
    pty: bool = False,
    avatar: FakeAvatar | SSHSessionForCowrieUser | None = None,
) -> tuple[bytes, int | None]:
    """Run `cmd` on an exec channel and send `chunks` as its stdin.

    Returns the channel output (stdout and stderr together) and the exit
    status, None while the command has not ended. `avatar` is the login the
    command runs in, root when none is given.
    """
    out = bytearray()
    ended: dict[str, int] = {}

    def process_ended(reason: object = None) -> None:
        value = getattr(reason, "value", None)
        ended["code"] = getattr(value, "exitCode", 0) if value is not None else 0

    transport = make_exec_transport(CaptureSink(), processEnded=process_ended)
    transport.write = out.extend
    transport.errReceived = out.extend
    lsp = insults.LoggingServerProtocol(
        protocol.HoneyPotExecProtocol, avatar or FakeAvatar(FakeServer()), cmd
    )
    lsp.has_pty = pty
    lsp.makeConnection(transport)
    try:
        for chunk in chunks:
            lsp.dataReceived(chunk)
        if eof:
            lsp.eofReceived()
        return bytes(out), ended.get("code")
    finally:
        lsp.connectionLost(connectionDone)


class PasswdExecTests(unittest.TestCase):
    """`ssh host passwd` as root, with the new password written to the channel."""

    def drive(
        self, cmd: bytes, *chunks: bytes, eof: bool = False, pty: bool = False
    ) -> tuple[bytes, int | None]:
        return drive(cmd, *chunks, eof=eof, pty=pty)

    def test_password_twice_updates_without_eof(self) -> None:
        """The answer comes with the second line: the client need not close
        its side of the channel first."""
        self.assertEqual(self.drive(b"passwd", b"secret\nsecret\n"), (UPDATED, 0))

    def test_lines_in_separate_packets(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"sec", b"ret\n", b"secret\n"), (UPDATED, 0)
        )

    def test_waits_for_the_second_line(self) -> None:
        self.assertEqual(self.drive(b"passwd", b"secret\n"), (PROMPTS, None))

    def test_last_line_without_newline(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"secret\nsecret", eof=True), (UPDATED, 0)
        )

    def test_existing_user(self) -> None:
        self.assertEqual(self.drive(b"passwd root", b"secret\nsecret\n"), (UPDATED, 0))

    def test_unknown_user(self) -> None:
        self.assertEqual(
            self.drive(b"passwd nosuchuser", b"secret\nsecret\n"),
            (b"passwd: user 'nosuchuser' does not exist\n", 1),
        )

    def test_mismatch(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"secret\nother\n"),
            (PROMPTS + b"Sorry, passwords do not match.\n" + UNCHANGED, 10),
        )

    def test_eof_before_the_first_line(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", eof=True),
            (
                b"New password: Password change has been aborted.\n" + UNCHANGED,
                10,
            ),
        )

    def test_eof_before_the_second_line(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"secret\n", eof=True),
            (PROMPTS + b"Password change has been aborted.\n" + UNCHANGED, 10),
        )

    def test_empty_password_three_times(self) -> None:
        asked = PROMPTS + b"No password has been supplied.\n"
        self.assertEqual(self.drive(b"passwd", b"\n" * 6), (asked * 3 + UNCHANGED, 10))

    def test_piped_password(self) -> None:
        self.assertEqual(
            self.drive(b"printf 'secret\\nsecret\\n' | passwd"), (UPDATED, 0)
        )

    def test_piped_single_line(self) -> None:
        self.assertEqual(
            self.drive(b"echo secret | passwd"),
            (PROMPTS + b"Password change has been aborted.\n" + UNCHANGED, 10),
        )

    def test_status_reaches_the_shell(self) -> None:
        out, code = self.drive(
            b"passwd nosuchuser; echo $?; passwd; echo $?", b"secret\nsecret\n"
        )
        self.assertEqual(
            out, b"passwd: user 'nosuchuser' does not exist\n1\n" + UPDATED + b"0\n"
        )
        self.assertEqual(code, 0)

    def test_pty_does_not_echo_the_password(self) -> None:
        out, code = self.drive(b"passwd", b"secret\rsecret\r", pty=True)
        self.assertNotIn(b"secret", out)
        self.assertIn(b"passwd: password updated successfully", out)
        self.assertEqual(code, 0)


CHANGING = b"Changing password for alice.\n"
CURRENT = CHANGING + b"Current password: "
NEW = CURRENT + b"New password: "
ASKED = CURRENT + PROMPTS


class PasswdUserTests(unittest.TestCase):
    """passwd called by a user who is not root."""

    def setUp(self) -> None:
        self.avatar = FakeAvatar(FakeServer())
        self.avatar.uid = self.avatar.gid = 1000
        self.avatar.username = "alice"
        self.avatar.home = "/home/alice"
        self.avatar.temporary = False  # type: ignore[attr-defined]

    def drive(
        self, cmd: bytes, *chunks: bytes, eof: bool = False, pty: bool = False
    ) -> tuple[bytes, int | None]:
        """Each call is a new exec channel of the same login: the channel
        gets a session object of its own, as in an SSH connection."""
        channel = SSHSessionForCowrieUser(self.avatar)
        return drive(cmd, *chunks, eof=eof, pty=pty, avatar=channel)

    def test_password_twice_updates_without_eof(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"old\nsecret\nsecret\n"),
            (ASKED + b"passwd: password updated successfully\n", 0),
        )

    def test_lines_in_separate_packets(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"ol", b"d\nsecret\n", b"secret\n"),
            (ASKED + b"passwd: password updated successfully\n", 0),
        )

    def test_waits_for_the_second_line(self) -> None:
        self.assertEqual(self.drive(b"passwd"), (CURRENT, None))
        self.assertEqual(self.drive(b"passwd", b"old\n"), (NEW, None))
        self.assertEqual(self.drive(b"passwd", b"old\nsecret\n"), (ASKED, None))

    def test_last_line_without_newline(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"old\nsecret\nsecret", eof=True),
            (ASKED + b"passwd: password updated successfully\n", 0),
        )

    def test_unknown_user(self) -> None:
        self.assertEqual(
            self.drive(b"passwd nosuchuser", b"old\nsecret\nsecret\n"),
            (b"passwd: user 'nosuchuser' does not exist\n", 1),
        )

    def test_existing_user(self) -> None:
        """Their own name is the only one a user may give."""
        self.assertEqual(
            self.drive(b"passwd alice", b"old\nsecret\nsecret\n"),
            (ASKED + b"passwd: password updated successfully\n", 0),
        )
        self.assertEqual(
            self.drive(b"passwd root", b"old\nsecret\nsecret\n"),
            (
                b"passwd: You may not view or modify password information for root.\n",
                1,
            ),
        )

    def test_mismatch(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"old\nsecret\nother\n"),
            (ASKED + b"Sorry, passwords do not match.\n" + UNCHANGED, 10),
        )

    def test_eof_before_the_first_line(self) -> None:
        self.assertEqual(self.drive(b"passwd", eof=True), (CURRENT + UNCHANGED, 10))

    def test_eof_before_the_second_line(self) -> None:
        aborted = b"Password change has been aborted.\n" + UNCHANGED
        self.assertEqual(
            self.drive(b"passwd", b"old\n", eof=True),
            (NEW + aborted, 10),
        )
        self.assertEqual(
            self.drive(b"passwd", b"old\nsecret\n", eof=True), (ASKED + aborted, 10)
        )

    def test_empty_current_password(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"\nsecret\nsecret\n"), (CURRENT + UNCHANGED, 10)
        )

    def test_empty_password_three_times(self) -> None:
        asked = PROMPTS + b"No password has been supplied.\n"
        self.assertEqual(
            self.drive(b"passwd", b"old\n" + b"\n" * 6),
            (CURRENT + asked * 3 + UNCHANGED, 10),
        )

    def test_short_password_three_times(self) -> None:
        asked = PROMPTS + b"You must choose a longer password.\n"
        self.assertEqual(
            self.drive(b"passwd", b"old\n" + b"abcde\n" * 6),
            (CURRENT + asked * 3 + UNCHANGED, 10),
        )

    def test_six_characters_are_enough(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"old\n123456\n123456\n"),
            (ASKED + b"passwd: password updated successfully\n", 0),
        )

    def test_same_password_then_another(self) -> None:
        self.assertEqual(
            self.drive(b"passwd", b"secret\nsecret\nsecret\nother1\nother1\n"),
            (
                ASKED
                + b"The password has not been changed.\n"
                + PROMPTS
                + b"passwd: password updated successfully\n",
                0,
            ),
        )

    def test_piped_password(self) -> None:
        self.assertEqual(
            self.drive(b"printf 'old\\nsecret\\nsecret\\n' | passwd"),
            (ASKED + b"passwd: password updated successfully\n", 0),
        )

    def test_piped_single_line(self) -> None:
        self.assertEqual(
            self.drive(b"echo old | passwd"),
            (
                NEW + b"Password change has been aborted.\n" + UNCHANGED,
                10,
            ),
        )

    def test_piped_to_a_shell(self) -> None:
        """Seen on the sensor: the line on stdout goes down the pipe."""
        out, code = self.drive(b"printf 'old\\nsecret\\nsecret\\n' | passwd | bash")
        self.assertEqual(
            out,
            ASKED[len(CHANGING) :]
            + b"passwd: password updated successfully\n"
            + b"bash: line 1: Changing: command not found\n",
        )
        self.assertEqual(code, 127)

    def test_new_password_is_the_current_one_afterwards(self) -> None:
        self.drive(b"passwd", b"old\nsecret\nsecret\n")
        self.assertEqual(
            self.drive(b"passwd", b"old\nother1\nother1\n"),
            (CURRENT + UNCHANGED, 10),
        )
        self.assertEqual(
            self.drive(b"passwd", b"secret\nother1\nother1\n"),
            (ASKED + b"passwd: password updated successfully\n", 0),
        )

    def test_status_reaches_the_shell(self) -> None:
        out, code = self.drive(
            b"passwd nosuchuser; echo $?; passwd; echo $?", b"old\nsecret\nsecret\n"
        )
        self.assertEqual(
            out,
            b"passwd: user 'nosuchuser' does not exist\n1\n"
            + ASKED
            + b"passwd: password updated successfully\n0\n",
        )
        self.assertEqual(code, 0)

    def test_pty_does_not_echo_the_password(self) -> None:
        out, code = self.drive(b"passwd", b"old\rsecret\rsecret\r", pty=True)
        self.assertNotIn(b"secret", out)
        self.assertNotIn(b"old", out.replace(b"password", b""))
        self.assertIn(b"passwd: password updated successfully", out)
        self.assertEqual(code, 0)


if __name__ == "__main__":
    unittest.main()
