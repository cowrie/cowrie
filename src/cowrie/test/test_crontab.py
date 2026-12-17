# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: A crontab that was installed must be there for the rest of the
# ABOUTME: session, in "crontab -l" and as a file, until "crontab -r".

from __future__ import annotations

from cowrie.commands import crontab
from cowrie.test.shell_session import PROMPT, ShellSessionTestCase

JOB = b"5 * * * * /bin/x"


class CrontabTests(ShellSessionTestCase):
    def install(self, text: str = JOB.decode()) -> bytes:
        return self._run(f"echo '{text}' | crontab -; echo $?")

    def test_without_a_crontab(self) -> None:
        for option in ("-l", "-r"):
            with self.subTest(option=option):
                self.assertEqual(
                    self._run(f"crontab {option}; echo $?"),
                    b"no crontab for root\n1\n",
                )
                self.assertEqual(self._run(f"crontab {option} 2>/dev/null"), b"")

    def test_install_list_remove(self) -> None:
        self.assertEqual(self.install(), b"0\n")
        self.assertEqual(self._run("crontab -l; echo $?"), JOB + b"\n0\n")
        self.assertEqual(self._run("crontab -r; crontab -l"), b"no crontab for root\n")

    def test_append_a_job_the_usual_way(self) -> None:
        self.install()
        self._run('(crontab -l 2>/dev/null; echo "@reboot /bin/y") | crontab -')
        self.assertEqual(self._run("crontab -l"), JOB + b"\n@reboot /bin/y\n")

    def test_the_file_below_the_spool_directory(self) -> None:
        self.install()
        lines = self._run(f"cat {crontab.SPOOL}/root").splitlines()
        self.assertEqual(len(lines), 4)
        self.assertRegex(lines[1], rb"^# \(- installed on \w{3} \w{3} .+\)$")
        self.assertEqual(lines[3], JOB)
        listing = self._run(f"ls -l {crontab.SPOOL}/root")
        self.assertRegex(listing, rb"^-rw------- 1 root crontab +\d+ ")

    def test_install_from_a_file(self) -> None:
        self._run(f"echo '{JOB.decode()}' > /tmp/c; crontab /tmp/c")
        self.assertEqual(self._run("crontab -l"), JOB + b"\n")
        self.assertIn(
            b"# (/tmp/c installed on ", self._run(f"cat {crontab.SPOOL}/root")
        )
        self.assertEqual(
            self._run("crontab /tmp/no; crontab /tmp"),
            b"/tmp/no: No such file or directory\n/tmp: Not a regular file.\n",
        )

    def test_install_from_the_terminal(self) -> None:
        self.proto.lineReceived(b"crontab -\n")
        self.proto.lineReceived(JOB + b"\n")
        self.proto.eofReceived()
        self.assertEqual(self.proto.cmdstack[-1].last_exit_code, 0)
        self.assertEqual(self._run("crontab -l"), JOB + b"\n")

    def test_missing_newline_at_the_end(self) -> None:
        self.install()
        self.assertEqual(
            self._run("printf '* * * * * z' | crontab -; echo $?"),
            b"new crontab file is missing newline before EOF, can't install.\n1\n",
        )
        self.assertEqual(self._run("crontab -l"), JOB + b"\n")

    def test_other_users(self) -> None:
        self._run(f"echo '{JOB.decode()}' | crontab -u nobody -")
        self.assertEqual(self._run("crontab -u nobody -l"), JOB + b"\n")
        self.assertEqual(
            self._run("crontab -l; crontab -u ../x -l"),
            b"no crontab for root\ncrontab:  user `../x' unknown\n",
        )

    def test_usage_errors(self) -> None:
        for arguments, message in (
            ("-z", b"unrecognized option"),
            ("-lr", b"only one operation permitted"),
            ("-l x", b"no arguments permitted after this option"),
        ):
            with self.subTest(arguments=arguments):
                output = self._run(f"crontab {arguments}; echo $?")
                self.assertIn(b"crontab: usage error: " + message + b"\n", output)
                self.assertTrue(output.endswith(b"\n1\n"))

    def test_found_where_debian_has_it(self) -> None:
        self.assertEqual(self._run("which crontab"), b"/usr/bin/crontab\n")
        self.assertTrue(self.tr.value().endswith(PROMPT))
