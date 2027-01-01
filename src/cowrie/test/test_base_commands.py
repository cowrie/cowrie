# SPDX-FileCopyrightText: 2016 Dave Germiquet
# SPDX-FileCopyrightText: 2016-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import unittest
from typing import Any

from cowrie.commands.php import Command_php
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport
from cowrie.test.shell_session import ShellSessionTestCase

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "
NONEXISTEN_FILE = "/path/to/the/file/that/does/not/exist"


class ShellBaseCommandsTests(unittest.TestCase):  # TODO: ps, history
    """Tests for basic commands from cowrie/commands/base.py."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def test_whoami_command(self) -> None:
        self.proto.lineReceived(b"whoami\n")
        self.assertEqual(self.tr.value(), b"root\n" + PROMPT)

    def test_users_command(self) -> None:
        self.proto.lineReceived(b"users \n")
        self.assertEqual(self.tr.value(), b"root\n" + PROMPT)

    def test_netstat_default_route(self) -> None:
        for line, default in (
            (b"netstat -r\n", b"default"),
            (b"netstat -rn\n", b"0.0.0.0"),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value().splitlines()[2].split()[0], default)

    # An interactive login shell says "logout" as it ends (bash 5.3).
    def test_exit_command(self) -> None:
        self.proto.lineReceived(b"exit\n")
        self.assertEqual(self.tr.value(), b"logout\n")

    def test_logout_command(self) -> None:
        self.proto.lineReceived(b"logout\n")
        self.assertEqual(self.tr.value(), b"logout\n")

    def test_ctrl_d_logs_out(self) -> None:
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), b"logout\n")

    def test_directory_as_command_reports_is_a_directory(self) -> None:
        # Typing a directory path as a command must report "Is a directory"
        # like bash, not crash the session. `/` resolves to an empty txtcmd
        # path that pointed at the txtcmds directory itself and raised an
        # uncaught IsADirectoryError, disconnecting the client.
        self.proto.lineReceived(b"/\n")
        self.assertEqual(self.tr.value(), b"-bash: /: Is a directory\n" + PROMPT)

    def test_subdirectory_as_command_reports_is_a_directory(self) -> None:
        self.proto.lineReceived(b"/bin\n")
        self.assertEqual(self.tr.value(), b"-bash: /bin: Is a directory\n" + PROMPT)

    def test_sync_command_succeeds_silently(self) -> None:
        # PATH finds /usr/bin/sync before /bin/sync; both must be txtcmds.
        for cmd in (b"sync", b"/usr/bin/sync", b"/bin/sync"):
            with self.subTest(cmd=cmd):
                self.tr.clear()
                self.proto.lineReceived(cmd + b"; echo $?\n")
                self.assertEqual(self.tr.value(), b"0\n" + PROMPT)

    def test_clear_command(self) -> None:
        self.proto.lineReceived(b"clear\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_hostname_command(self) -> None:
        self.proto.lineReceived(b"hostname unitChanged\n")
        self.assertEqual(self.tr.value(), b"root@unitChanged:~# ")

    def test_reset_command(self) -> None:
        self.proto.lineReceived(b"reset\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_id_command(self) -> None:
        self.proto.lineReceived(b"id\n")
        self.assertEqual(
            self.tr.value(), b"uid=0(root) gid=0(root) groups=0(root)\n" + PROMPT
        )

    def test_passwd_command(self) -> None:
        self.proto.lineReceived(b"passwd\n")
        self.proto.lineReceived(b"changeme\n")
        self.proto.lineReceived(b"changeme\n")
        self.assertEqual(
            self.tr.value(),
            b"New password: Retype new password: passwd: password updated successfully\n"
            + PROMPT,
        )

    def test_shutdown_command(self) -> None:
        for command in (b"shutdown", b"poweroff", b"halt"):
            with self.subTest(command=command):
                self.proto.lineReceived(command + b"\n")
                self.assertEqual(
                    self.tr.value(),
                    b"Try `shutdown --help' for more information.\n" + PROMPT,
                )  # TODO: Is it right?..
                self.tr.clear()

    def test_date_command(self) -> None:
        self.proto.lineReceived(b"date\n")
        self.assertRegex(
            self.tr.value(),
            rb"[A-Za-z]{3} [A-Za-z]{3} \d{2} \d{2}:\d{2}:\d{2} UTC \d{4}\n" + PROMPT,
        )

    def test_date_format_operand(self) -> None:
        self.proto.lineReceived(b"date +%s\n")
        self.assertRegex(self.tr.value(), rb"^\d{10}\n" + PROMPT + rb"$")
        self.tr.clear()
        self.proto.lineReceived(b"date -u +%Y-%m-%dT%H:%M:%SZ\n")
        self.assertRegex(
            self.tr.value(), rb"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ\n" + PROMPT + rb"$"
        )
        self.tr.clear()
        self.proto.lineReceived(b"date +%%s-%N\n")
        self.assertRegex(self.tr.value(), rb"^%s-\d{9}\n" + PROMPT + rb"$")

    def test_bash_command(self) -> None:
        self.proto.lineReceived(b"bash\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_sh_command(self) -> None:
        self.proto.lineReceived(b"sh -c id\n")
        self.assertEqual(
            self.tr.value(), b"uid=0(root) gid=0(root) groups=0(root)\n" + PROMPT
        )

    def test_php_help_command(self) -> None:
        self.proto.lineReceived(b"php -h\n")
        self.assertEqual(self.tr.value(), Command_php.HELP.encode() + PROMPT)

    def test_php_version_command(self) -> None:
        self.proto.lineReceived(b"php -v\n")
        self.assertEqual(self.tr.value(), Command_php.VERSION.encode() + PROMPT)

    def test_run_directory_as_command(self) -> None:
        self.proto.lineReceived(b"./\n")
        self.assertEqual(self.tr.value(), b"-bash: ./: Is a directory\n" + PROMPT)

    def test_run_nonexistent_command(self) -> None:
        self.proto.lineReceived(b"definitelynotacommand\n")
        self.assertEqual(
            self.tr.value(),
            b"-bash: definitelynotacommand: command not found\n" + PROMPT,
        )

    def test_run_nonexistent_path_command(self) -> None:
        self.proto.lineReceived(b"./nope\n")
        self.assertEqual(
            self.tr.value(), b"-bash: ./nope: No such file or directory\n" + PROMPT
        )

    def test_run_nonexistent_relative_path_command(self) -> None:
        # A name with a slash in it is a path, wherever the slash is: bash
        # does not search PATH for it, so it is a missing file, not a
        # missing command. A dot alone does not make a name a path.
        for line, expected in (
            (b"nodir/nope\n", b"-bash: nodir/nope: No such file or directory\n"),
            (b"tmp/../nope\n", b"-bash: tmp/../nope: No such file or directory\n"),
            (b".nope\n", b"-bash: .nope: command not found\n"),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_run_existing_relative_path_command(self) -> None:
        # A name with a slash in it is run from where it points, not looked
        # up in PATH: bash runs bin/id from /usr, and refuses a file that is
        # not executable.
        ROOT_ID = b"uid=0(root) gid=0(root) groups=0(root)\n"
        for line, expected, prompt in (
            (b"cd /usr; bin/id\n", ROOT_ID, b"root@unitTest:/usr# "),
            (b"cd /; usr/bin/id\n", ROOT_ID, b"root@unitTest:/# "),
            (
                b"cd /; etc/passwd; echo $?\n",
                b"-bash: etc/passwd: Permission denied\n126\n",
                b"root@unitTest:/# ",
            ),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + prompt)

    def test_run_relative_directory_as_command(self) -> None:
        self.proto.lineReceived(b"cd /; usr/bin\n")
        self.assertEqual(
            self.tr.value(), b"-bash: usr/bin: Is a directory\nroot@unitTest:/# "
        )

    def test_chattr_command(self) -> None:
        self.proto.lineReceived(b"chattr\n")
        self.assertEqual(
            self.tr.value(),
            b"Usage: chattr [-RVf] [-+=AacDdeijsSu] [-v version] files...\n" + PROMPT,
        )

    def test_set_command(self) -> None:
        self.proto.lineReceived(b"set\n")
        self.assertEqual(
            self.tr.value(),
            b"COLUMNS=80\nHOME=/root\nLINES=25\nLOGNAME=root\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nPWD=/root\nTMOUT=1800\nUSER=root\n"
            + PROMPT,
        )

    def test_unset_command(self) -> None:
        self.proto.lineReceived(b"unset\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_export_command(self) -> None:
        self.proto.lineReceived(b"export\n")
        self.assertEqual(
            self.tr.value(),
            b'declare -x HOME="/root"\n'
            b'declare -x LOGNAME="root"\n'
            b'declare -x PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n'
            b'declare -x PWD="/root"\n'
            b'declare -x TMOUT="1800"\n'
            b'declare -x USER="root"\n' + PROMPT,
        )

    def test_nop_commands(self) -> None:
        for command in (
            b"umask",
            b"alias",
            b"jobs",
            b"/bin/killall5",
            b"chown",
            b"chgrp",
        ):
            with self.subTest(command=command):
                self.proto.lineReceived(command + b"\n")
                self.assertEqual(self.tr.value(), PROMPT)
                self.tr.clear()

    def test_cd_output(self) -> None:
        path = "/usr/bin"

        self.proto.lineReceived(f"cd {path:s}".encode())
        self.assertEqual(self.tr.value(), PROMPT.replace(b"~", path.encode()))
        self.assertEqual(self.proto.cmdstack[0].cwd, path)

    def test_cd_error_output(self) -> None:
        self.proto.lineReceived(f"cd {NONEXISTEN_FILE:s}".encode())
        self.assertEqual(
            self.tr.value(),
            f"-bash: cd: {NONEXISTEN_FILE:s}: No such file or directory\n".encode()
            + PROMPT,
        )


class ShellFileCommandsTests(unittest.TestCase):
    proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
    tr = FakeTransport("", "31337")
    cpuinfo = proto.fs.file_contents("/proc/cpuinfo")

    @classmethod
    def setUpClass(cls) -> None:
        cls.proto.makeConnection(cls.tr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proto.connectionLost()

    def setUp(self) -> None:
        self.tr.clear()

    def test_cat_output(self) -> None:
        self.proto.lineReceived(b"cat /proc/cpuinfo\n")
        self.assertEqual(self.tr.value(), self.cpuinfo + PROMPT)

    def test_grep_output(self) -> None:
        lines = [line.strip() for line in self.cpuinfo.splitlines() if b"cpu" in line]
        lines.append(b"")
        self.proto.lineReceived(b"grep cpu /proc/cpuinfo\n")
        self.assertEqual(self.tr.value(), b"\n".join(lines) + PROMPT)

    def test_tail_output(self) -> None:
        lines = [line.strip() for line in self.cpuinfo.splitlines()][-10:]
        lines.append(b"")
        self.proto.lineReceived(b"tail -n 10 /proc/cpuinfo\n")
        self.assertEqual(self.tr.value(), b"\n".join(lines) + PROMPT)

    def test_head_output(self) -> None:
        lines = [line.strip() for line in self.cpuinfo.splitlines()][:10]
        lines.append(b"")
        self.proto.lineReceived(b"head -n 10 /proc/cpuinfo\n")
        self.assertEqual(self.tr.value(), b"\n".join(lines) + PROMPT)

    def test_rm_output(self) -> None:
        self.proto.lineReceived(b"rm /usr/bin/sed\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_rm_error_output(self) -> None:
        self.proto.lineReceived(f"rm {NONEXISTEN_FILE:s}\n".encode())
        self.assertEqual(
            self.tr.value(),
            f"rm: cannot remove '{NONEXISTEN_FILE:s}': No such file or directory\n".encode()
            + PROMPT,
        )

    def test_cp_output(self) -> None:
        self.proto.lineReceived(b"cp /usr/bin/sed /tmp\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_cp_error_output(self) -> None:
        self.proto.lineReceived(f"cp {NONEXISTEN_FILE:s} /tmp\n".encode())
        self.assertEqual(
            self.tr.value(),
            f"cp: cannot stat '{NONEXISTEN_FILE:s}': No such file or directory\n".encode()
            + PROMPT,
        )

    def test_mv_output(self) -> None:
        self.proto.lineReceived(b"mv /usr/bin/awk /tmp\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_mv_error_output(self) -> None:
        self.proto.lineReceived(f"mv {NONEXISTEN_FILE:s} /tmp\n".encode())
        self.assertEqual(
            self.tr.value(),
            f"mv: cannot stat '{NONEXISTEN_FILE:s}': No such file or directory\n".encode()
            + PROMPT,
        )

    def test_cp_mv_errors_match_coreutils(self) -> None:
        """Wording and quoting from coreutils 9.1 (Debian 12), C locale."""
        for line, expected in (
            (
                b"cp",
                b"cp: missing file operand\nTry 'cp --help' for more information.\n",
            ),
            (
                b"cp /etc/passwd",
                b"cp: missing destination file operand after '/etc/passwd'\n"
                b"Try 'cp --help' for more information.\n",
            ),
            (
                b"cp /etc/passwd /etc/group /etc/hostname",
                b"cp: target '/etc/hostname': Not a directory\n",
            ),
            (
                b"cp /etc/passwd /etc/group /nodir",
                b"cp: target '/nodir': No such file or directory\n",
            ),
            (
                b"cp /etc/passwd /nodir/x",
                b"cp: cannot create regular file '/nodir/x': No such file or directory\n",
            ),
            (b"cp /etc /tmp", b"cp: -r not specified; omitting directory '/etc'\n"),
            (
                b"mv",
                b"mv: missing file operand\nTry 'mv --help' for more information.\n",
            ),
            (
                b"mv /etc/passwd /etc/group /etc/hostname",
                b"mv: target '/etc/hostname': Not a directory\n",
            ),
            (
                b"mv /etc/passwd /nodir/x",
                b"mv: cannot move '/etc/passwd' to '/nodir/x': No such file or directory\n",
            ),
            (
                b"touch",
                b"touch: missing file operand\nTry 'touch --help' for more information.\n",
            ),
            (
                b"touch nodir/x",
                b"touch: cannot touch 'nodir/x': No such file or directory\n",
            ),
            (b"rm /tmp", b"rm: cannot remove '/tmp': Is a directory\n"),
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(self.tr.value(), expected + PROMPT)

    def test_mkdir_output(self) -> None:
        path = "/tmp/hello"

        self.proto.lineReceived(f"mkdir {path:s}\n".encode())
        self.assertEqual(self.tr.value(), PROMPT)
        self.assertTrue(self.proto.fs.exists(path))
        self.assertTrue(self.proto.fs.isdir(path))

    def test_mkdir_error_output(self) -> None:
        path = "/etc"

        self.proto.lineReceived(f"mkdir {path:s}\n".encode())
        self.assertEqual(
            self.tr.value(),
            f"mkdir: cannot create directory '{path:s}': File exists\n".encode()
            + PROMPT,
        )

    def test_rmdir_output(self) -> None:
        path = "/tmp/bye"

        self.proto.lineReceived(f"mkdir {path:s}\n".encode())
        self.tr.clear()
        self.proto.lineReceived(f"rmdir {path:s}\n".encode())
        self.assertEqual(self.tr.value(), PROMPT)
        self.assertFalse(self.proto.fs.exists(path))

    def test_rmdir_error_output(self) -> None:
        self.proto.lineReceived(f"rmdir {NONEXISTEN_FILE:s}\n".encode())
        self.assertEqual(
            self.tr.value(),
            f"rmdir: failed to remove '{NONEXISTEN_FILE:s}': No such file or directory\n".encode()
            + PROMPT,
        )

    def test_pwd_output(self) -> None:
        self.proto.lineReceived(b"pwd\n")
        self.assertEqual(
            self.tr.value(), self.proto.cmdstack[0].cwd.encode() + b"\n" + PROMPT
        )

    def test_touch_output(self) -> None:
        path = "/tmp/test.txt"

        self.proto.lineReceived(f"touch {path:s}\n".encode())
        self.assertEqual(self.tr.value(), PROMPT)
        self.assertTrue(self.proto.fs.exists(path))


class ShellPipeCommandsTests(unittest.TestCase):
    proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
    tr = FakeTransport("", "31337")

    @classmethod
    def setUpClass(cls) -> None:
        cls.proto.makeConnection(cls.tr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proto.connectionLost()

    def setUp(self) -> None:
        self.tr.clear()

    def test_shell_pipe_with_cat_tail(self) -> None:
        self.proto.lineReceived(b"echo test | tail -n 1\n")
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_shell_pipe_with_cat_head(self) -> None:
        self.proto.lineReceived(b"echo test | head -n 1\n")
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    # def test_shell_busybox_with_cat_and_sudo_grep(self) -> None:
    #     self.proto.lineReceived(b'busybox cat /proc/cpuinfo | sudo grep cpu \n')


class ShellIptablesCommandTests(ShellSessionTestCase):
    """Tests for the chain argument of cowrie/commands/iptables.py."""

    def _tables(self) -> dict[str, list[Any]]:
        tables: dict[str, list[Any]] = self.proto.user.server.iptables["filter"]
        return tables

    def test_list_one_chain(self) -> None:
        output = self._run("iptables -L INPUT -n")
        self.assertIn(b"Chain INPUT", output)
        self.assertNotIn(b"Chain OUTPUT", output)

    def test_list_every_chain(self) -> None:
        output = self._run("iptables -L")
        for chain in (b"INPUT", b"FORWARD", b"OUTPUT"):
            self.assertIn(b"Chain " + chain, output)

    def test_list_rules_of_one_chain(self) -> None:
        self.assertEqual(self._run("iptables -S OUTPUT"), b"-P OUTPUT ACCEPT\n")

    def test_list_unknown_chain(self) -> None:
        for cmd in (
            "iptables -L NOSUCHCHAIN",
            "iptables -S NOSUCHCHAIN",
            "iptables -F NOSUCHCHAIN",
            "iptables -L ''",
            "iptables -S ''",
            "iptables -F ''",
        ):
            with self.subTest(cmd=cmd):
                self.assertEqual(
                    self._run(cmd),
                    b"iptables: No chain/target/match by that name.\n",
                )

    def test_list_chain_after_flag(self) -> None:
        output = self._run("iptables -L -n INPUT")
        self.assertIn(b"Chain INPUT", output)
        self.assertNotIn(b"Chain OUTPUT", output)

    def test_flush_one_chain(self) -> None:
        self._run("iptables -L")
        for rules in self._tables().values():
            rules.append("rule")
        self._run("iptables -F OUTPUT")
        self.assertEqual(self._tables()["OUTPUT"], [])
        self.assertIn("rule", self._tables()["INPUT"])

    def test_flush_every_chain(self) -> None:
        self._run("iptables -L")
        for rules in self._tables().values():
            rules.append("rule")
        self._run("iptables -F")
        self.assertEqual([r for rules in self._tables().values() for r in rules], [])
