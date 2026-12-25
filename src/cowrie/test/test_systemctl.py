# SPDX-FileCopyrightText: 2026 Ahmad Adeel Sair
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for systemctl, compared with systemd 252 of Debian 12: jobs,
# ABOUTME: is-active, unit name mangling and the messages and exit codes.

from __future__ import annotations

import unittest

from cowrie.commands.systemctl import mangle
from cowrie.test.shell_session import ShellSessionTestCase


class SystemctlJobTests(ShellSessionTestCase):
    def test_restart_sshd_as_intruders_do(self) -> None:
        # Seen on a sensor: a bot that adds its key to authorized_keys and sets
        # PermitRootLogin yes, then restarts sshd so the change takes effect.
        for line in (
            "systemctl restart sshd.service",
            "systemctl restart sshd",
            "systemctl reload ssh",
            "/usr/bin/systemctl restart ssh",
            "/bin/systemctl try-restart ssh",
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line + "; echo $?"), b"0\n")

    def test_a_unit_that_does_not_exist(self) -> None:
        self.assertEqual(
            self._run("systemctl start xmrig; echo $?"),
            b"Failed to start xmrig.service: Unit xmrig.service not found.\n5\n",
        )
        self.assertEqual(
            self._run("systemctl restart firewalld.service; echo $?"),
            b"Failed to restart firewalld.service: Unit firewalld.service not found.\n5\n",
        )

    def test_stopping_a_unit_that_does_not_exist(self) -> None:
        self.assertEqual(
            self._run("systemctl stop firewalld; echo $?"),
            b"Failed to stop firewalld.service: Unit firewalld.service not loaded.\n5\n",
        )

    def test_job_types_in_messages(self) -> None:
        for verb, job in (
            ("condrestart", "try-restart"),
            ("force-reload", "reload-or-try-restart"),
            ("reload-or-restart", "reload-or-restart"),
            ("condstop", "stop"),
        ):
            with self.subTest(verb=verb):
                why = b"not loaded" if job == "stop" else b"not found"
                self.assertEqual(
                    self._run(f"systemctl {verb} x"),
                    f"Failed to {job} x.service: Unit x.service ".encode()
                    + why
                    + b".\n",
                )

    def test_reload_of_a_unit_without_execreload(self) -> None:
        self.assertEqual(
            self._run("systemctl reload cron; echo $?"),
            b"Failed to reload cron.service: Job type reload is not applicable"
            b" for unit cron.service.\n3\n",
        )

    def test_an_alias_names_the_unit_it_stands_for(self) -> None:
        self.assertEqual(
            self._run("systemctl reload syslog"),
            b"Failed to reload syslog.service: Job type reload is not applicable"
            b" for unit rsyslog.service.\n",
        )

    def test_stop_then_reload_then_start(self) -> None:
        self.assertEqual(self._run("systemctl stop nginx; echo $?"), b"0\n")
        self.assertEqual(
            self._run("systemctl is-active nginx; echo $?"), b"inactive\n3\n"
        )
        self.assertEqual(
            self._run("systemctl reload nginx; echo $?"),
            b"nginx.service is not active, cannot reload.\n1\n",
        )
        self.assertEqual(self._run("systemctl try-restart nginx"), b"")
        self.assertEqual(self._run("systemctl is-active nginx"), b"inactive\n")
        self.assertEqual(self._run("systemctl start nginx; echo $?"), b"0\n")
        self.assertEqual(self._run("systemctl is-active nginx"), b"active\n")

    def test_each_unit_in_turn_and_the_first_error_counts(self) -> None:
        self._run("systemctl stop nginx")
        self.assertEqual(
            self._run("systemctl reload nginx cron x; echo $?"),
            b"Failed to reload cron.service: Job type reload is not applicable"
            b" for unit cron.service.\n"
            b"Failed to reload x.service: Unit x.service not found.\n"
            b"nginx.service is not active, cannot reload.\n3\n",
        )

    def test_a_unit_file_written_by_the_intruder(self) -> None:
        self._run(
            "printf '[Service]\\nExecStart=/tmp/x\\n' > /etc/systemd/system/x.service"
        )
        self.assertEqual(self._run("systemctl daemon-reload; echo $?"), b"0\n")
        self.assertEqual(self._run("systemctl is-active x"), b"inactive\n")
        self.assertEqual(self._run("systemctl start x; echo $?"), b"0\n")
        self.assertEqual(self._run("systemctl is-active x"), b"active\n")
        self.assertEqual(
            self._run("systemctl reload x; echo $?"),
            b"Failed to reload x.service: Job type reload is not applicable"
            b" for unit x.service.\n3\n",
        )

    def test_a_unit_file_with_execreload(self) -> None:
        self._run(
            "printf '[Service]\\nExecStart=/tmp/y\\nExecReload=/bin/kill -HUP $MAINPID\\n'"
            " > /etc/systemd/system/y.service"
        )
        self._run("systemctl start y")
        self.assertEqual(self._run("systemctl reload y; echo $?"), b"0\n")

    def test_a_glob_matches_loaded_units(self) -> None:
        self.assertEqual(self._run("systemctl stop 'ng*'; echo $?"), b"0\n")
        self.assertEqual(self._run("systemctl is-active nginx"), b"inactive\n")
        self.assertEqual(self._run("systemctl stop 'nothing*'; echo $?"), b"0\n")

    def test_without_a_unit(self) -> None:
        self.assertEqual(
            self._run("systemctl restart; echo $?"), b"Too few arguments.\n1\n"
        )


class SystemctlIsActiveTests(ShellSessionTestCase):
    def test_running_and_unknown_units(self) -> None:
        self.assertEqual(self._run("systemctl is-active ssh; echo $?"), b"active\n0\n")
        self.assertEqual(
            self._run("systemctl is-active kinsing; echo $?"), b"inactive\n3\n"
        )
        self.assertEqual(
            self._run("systemctl is-active kinsing sshd; echo $?"),
            b"inactive\nactive\n0\n",
        )

    def test_quiet(self) -> None:
        self.assertEqual(self._run("systemctl is-active -q ssh; echo $?"), b"0\n")
        self.assertEqual(self._run("systemctl --quiet is-active x; echo $?"), b"3\n")

    def test_check_is_the_old_name(self) -> None:
        self.assertEqual(self._run("systemctl check cron"), b"active\n")


class SystemctlCommandLineTests(ShellSessionTestCase):
    def test_unknown_verb(self) -> None:
        self.assertEqual(
            self._run("systemctl frobnicate; echo $?"),
            b"Unknown command verb frobnicate.\n1\n",
        )

    def test_verbs_that_are_not_emulated_succeed(self) -> None:
        for line in ("systemctl enable x", "systemctl status ssh", "systemctl"):
            with self.subTest(line=line):
                self.assertEqual(self._run(line + "; echo $?"), b"0\n")

    def test_daemon_reload_takes_no_unit(self) -> None:
        self.assertEqual(
            self._run("systemctl daemon-reload x; echo $?"),
            b"Too many arguments.\n1\n",
        )

    def test_options_anywhere(self) -> None:
        self.assertEqual(
            self._run("systemctl restart --no-block ssh -q; echo $?"), b"0\n"
        )

    def test_unknown_options(self) -> None:
        self.assertEqual(
            self._run("systemctl --frob restart ssh; echo $?"),
            b"systemctl: unrecognized option '--frob'\n1\n",
        )
        self.assertEqual(
            self._run("systemctl -z restart ssh; echo $?"),
            b"systemctl: invalid option -- 'z'\n1\n",
        )
        self.assertEqual(
            self._run("systemctl restart ssh -t; echo $?"),
            b"systemctl: option requires an argument -- 't'\n1\n",
        )
        self.assertEqual(
            self._run("systemctl --re restart ssh; echo $?"),
            b"systemctl: option '--re' is ambiguous; possibilities:"
            b" '--reverse' '--recursive' '--reboot-argument' '--read-only'\n1\n",
        )

    def test_an_escaped_name(self) -> None:
        self.assertEqual(
            self._run("systemctl start 'a b'; echo $?"),
            b'Invalid unit name "a b" escaped as "a\\x20b"'
            b" (maybe you should use systemd-escape?).\n"
            b"Failed to start a\\x20b.service: Unit a\\x20b.service not found.\n5\n",
        )


class MangleTests(unittest.TestCase):
    def test_names(self) -> None:
        for name, unit in (
            ("sshd", "sshd.service"),
            ("ssh.socket", "ssh.socket"),
            ("getty@tty1", "getty@tty1.service"),
            ("foo.bar", "foo.bar.service"),
            ("x/y", "x-y.service"),
            ("/", "-.mount"),
            ("/home/user", "home-user.mount"),
            ("/dev/sda1", "dev-sda1.device"),
            ("/dev", "dev.device"),
            ("/srv/a-b", "srv-a\\x2db.mount"),
            ("ng*", "ng*"),
        ):
            with self.subTest(name=name):
                self.assertEqual(mangle(name)[0], unit)
