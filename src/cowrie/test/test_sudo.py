# SPDX-FileCopyrightText: 2026 LAS-101
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for sudo: its options, privilege listing, errors and exit
# ABOUTME: status, compared with sudo 1.9.13p3 of Debian 12.

from __future__ import annotations

from cowrie.commands.sudo import HELP, USAGE, VERSION
from cowrie.test.shell_session import ShellSessionTestCase

DEFAULTS = (
    "Matching Defaults entries for root on unitTest:\n"
    "    env_reset, mail_badpass,\n"
    "    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin"
    "\\:/sbin\\:/bin,\n"
    "    use_pty\n"
    "\n"
    "User root may run the following commands on unitTest:\n"
)
LISTING = DEFAULTS + "    (ALL : ALL) ALL\n"
LONG_LISTING = DEFAULTS + (
    "\n"
    "Sudoers entry:\n"
    "    RunAsUsers: ALL\n"
    "    RunAsGroups: ALL\n"
    "    Commands:\n"
    "\tALL\n"
)


class ShellSudoTests(ShellSessionTestCase):
    def _check(self, line: str, output: str, status: int) -> None:
        with self.subTest(line=line):
            self.assertEqual(
                self._run(f"{line}; echo $?").decode(), f"{output}{status}\n"
            )

    def test_list_privileges(self) -> None:
        for line in (
            "sudo -l",
            "sudo -n -l",
            "sudo -nl",
            "sudo -k -l",
            "sudo --list",
            "sudo --lis",
        ):
            self._check(line, LISTING, 0)

    def test_list_privileges_in_long_format(self) -> None:
        for line in ("sudo -ll", "sudo -l -l", "sudo --list --list"):
            self._check(line, LONG_LISTING, 0)

    def test_list_a_command(self) -> None:
        self._check("sudo -l ls -la", "/usr/bin/ls -la\n", 0)
        self._check("sudo -l /bin/ls", "/bin/ls\n", 0)
        self._check("sudo -l nosuch", "sudo: nosuch: command not found\n", 1)
        self._check("sudo -l /bin/nosuch", "sudo: /bin/nosuch: command not found\n", 1)
        self._check("sudo -l /etc/passwd", "sudo: /etc/passwd: command not found\n", 1)

    def test_listing_goes_to_stdout(self) -> None:
        self.assertEqual(self._run("sudo -l 2>/dev/null"), LISTING.encode())
        self.assertEqual(self._run("sudo -l | grep ALL"), b"    (ALL : ALL) ALL\n")

    def test_version_and_help(self) -> None:
        for line in ("sudo -V", "sudo --version"):
            self._check(line, VERSION, 0)
        for line in ("sudo -h", "sudo --help"):
            self._check(line, HELP, 0)

    def test_timestamp_options_are_silent(self) -> None:
        for option in (
            "-k",
            "-K",
            "-v",
            "--reset-timestamp",
            "--remove-timestamp",
            "--validate",
            "-S -k",
            "-n -v",
            "-u root -v",
        ):
            self._check(f"sudo {option}", "", 0)

    def test_timestamp_options_with_an_option_they_do_not_take(self) -> None:
        for options in ("-n -k", "-n -K", "-u root -k", "-E -v"):
            self._check(f"sudo {options}", USAGE, 1)

    def test_timestamp_options_with_a_command(self) -> None:
        self._check("sudo -k echo hi", "hi\n", 0)
        self._check("sudo -K echo hi", USAGE, 1)
        self._check("sudo -v echo hi", USAGE, 1)

    def test_command_not_found(self) -> None:
        for cmd in ("nosuch", "./nosuch", "/bin/nosuch"):
            self._check(f"sudo {cmd}", f"sudo: {cmd}: command not found\n", 1)
        self._check("sudo -- nosuch", "sudo: nosuch: command not found\n", 1)

    def test_no_command(self) -> None:
        for line in ("sudo", "sudo -n", "sudo FOO=bar"):
            self._check(line, USAGE, 1)

    def test_errors_go_to_stderr(self) -> None:
        self.assertEqual(self._run("sudo 2>/dev/null"), b"")
        self.assertEqual(self._run("sudo nosuch 2>/dev/null"), b"")

    def test_options_it_does_not_have(self) -> None:
        self._check("sudo -x", f"sudo: invalid option -- 'x'\n{USAGE}", 1)
        self._check("sudo --bogus", f"sudo: unrecognized option '--bogus'\n{USAGE}", 1)

    def test_options_without_their_argument(self) -> None:
        self._check("sudo -u", f"sudo: option requires an argument -- 'u'\n{USAGE}", 1)
        self._check(
            "sudo --user", f"sudo: option '--user' requires an argument\n{USAGE}", 1
        )

    def test_only_one_mode(self) -> None:
        message = (
            "sudo: Only one of the -e, -h, -i, -K, -l, -s, -v or -V options "
            "may be specified\n"
        )
        for line in (
            "sudo -l -v",
            "sudo -V -l",
            "sudo -h -l",
            "sudo -i -s echo hi",
            "sudo -i -l",
            "sudo -s -V",
            "sudo -e -i",
            "sudo -i -v",
        ):
            self._check(line, message + USAGE, 1)

    def test_double_dash_stops_settings_and_options(self) -> None:
        for line in (
            "sudo -- FOO=bar echo hi",
            "sudo -- FOO=bar -l",
            "sudo -- FOO=bar",
        ):
            self._check(line, "sudo: FOO=bar: command not found\n", 1)
        # '--' as an option's argument does not end option parsing.
        self._check("sudo -p -- FOO=bar echo hi", "hi\n", 0)

    def test_runs_the_command(self) -> None:
        for line in (
            "sudo echo hi",
            "sudo -n echo hi",
            "sudo -i echo hi",
            "sudo -s echo hi",
            "sudo --host=myhost echo hi",
            "sudo -u nobody echo hi",
            "sudo --user=nobody echo hi",
            "sudo FOO=bar echo hi",
            "sudo FOO=bar -n echo hi",
            "sudo -- echo hi",
            "echo pw | sudo -S echo hi",
        ):
            self._check(line, "hi\n", 0)

    def test_options_of_the_command_are_its_own(self) -> None:
        self._check("sudo echo -l", "-l\n", 0)
        self._check("sudo echo --list A=b", "--list A=b\n", 0)

    def test_status_of_the_command(self) -> None:
        self._check("sudo false", "", 1)
        self._check("sudo -n true", "", 0)
