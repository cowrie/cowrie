# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests that cwd is per-shell, like a process: cd in a substitution
# ABOUTME: or nested shell must not change the parent shell's directory.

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

PROMPT = b"root@unitTest:~# "
PROMPT_TMP = b"root@unitTest:/tmp# "


class ShellCwdTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def test_top_level_cd_persists(self) -> None:
        self.proto.lineReceived(b"cd /tmp; pwd\n")
        self.assertEqual(self.tr.value(), b"/tmp\n" + PROMPT_TMP)

    def test_substitution_sees_its_own_cd(self) -> None:
        self.proto.lineReceived(b"echo $(cd /tmp; pwd)\n")
        self.assertEqual(self.tr.value(), b"/tmp\n" + PROMPT)

    def test_substitution_cd_does_not_leak(self) -> None:
        self.proto.lineReceived(b"echo $(cd /tmp; pwd); pwd\n")
        self.assertEqual(self.tr.value(), b"/tmp\n/root\n" + PROMPT)

    def test_substitution_inherits_parent_cwd(self) -> None:
        self.proto.lineReceived(b"cd /etc\n")
        self.tr.clear()
        self.proto.lineReceived(b"echo $(pwd)\n")
        self.assertEqual(self.tr.value(), b"/etc\nroot@unitTest:/etc# ")

    def test_nested_sh_cd_does_not_leak(self) -> None:
        self.proto.lineReceived(b"sh -c 'cd /tmp; pwd'; pwd\n")
        self.assertEqual(self.tr.value(), b"/tmp\n/root\n" + PROMPT)

    def test_relative_path_resolves_against_shell_cwd(self) -> None:
        self.proto.lineReceived(b"cd /etc; cat passwd\n")
        out = self.tr.value()
        self.assertIn(b"root:", out)

    # PWD and OLDPWD, as bash keeps them; checked against bash 5.3.
    def run_cd(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line + b"\n")
        out: bytes = self.tr.value()
        return out[: out.rindex(b"root@unitTest:")]

    def test_pwd_is_set_and_exported_at_login(self) -> None:
        self.assertEqual(self.run_cd(b'echo "[$PWD][$OLDPWD]"'), b"[/root][]\n")
        self.assertEqual(self.run_cd(b"env | grep '^PWD='"), b"PWD=/root\n")

    def test_cd_updates_pwd_and_oldpwd(self) -> None:
        self.assertEqual(
            self.run_cd(b'cd /tmp; echo "[$PWD][$OLDPWD]"; env | grep "^OLDPWD="'),
            b"[/tmp][/root]\nOLDPWD=/root\n",
        )
        # A cd in a subshell changes neither the directory nor PWD outside.
        self.assertEqual(self.run_cd(b"(cd /etc); echo $PWD"), b"/tmp\n")
        # A failed cd leaves both as they were.
        self.assertEqual(
            self.run_cd(b'cd /nonexistent; echo "$PWD $OLDPWD $?"'),
            b"-bash: cd: /nonexistent: No such file or directory\n/tmp /root 1\n",
        )

    def test_cd_dash_returns_and_prints_the_directory(self) -> None:
        self.assertEqual(
            self.run_cd(b"cd -; echo $?"), b"-bash: cd: OLDPWD not set\n1\n"
        )
        self.assertEqual(
            self.run_cd(b"cd /tmp; cd /usr; cd -; cd -; pwd"), b"/tmp\n/usr\n/usr\n"
        )

    def test_cd_home_options_and_errors(self) -> None:
        self.assertEqual(self.run_cd(b"HOME=/tmp; cd; pwd"), b"/tmp\n")
        self.assertEqual(
            self.run_cd(b"unset HOME; cd; echo $?"), b"-bash: cd: HOME not set\n1\n"
        )
        self.assertEqual(
            self.run_cd(b"cd -P /etc; cd -L /tmp; cd -- /usr; pwd"), b"/usr\n"
        )
        self.assertEqual(
            self.run_cd(b"cd /tmp /usr; echo $?"), b"-bash: cd: too many arguments\n2\n"
        )
        self.assertEqual(
            self.run_cd(b'cd ""; echo $?'), b"-bash: cd: null directory\n1\n"
        )
        self.assertEqual(
            self.run_cd(b"cd -x /tmp; echo $?"),
            b"-bash: cd: -x: invalid option\ncd: usage: cd [-L|[-P [-e]]] [-@] [dir]\n2\n",
        )
