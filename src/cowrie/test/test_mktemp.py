# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: mktemp must create the file or directory it names and report a bad
# ABOUTME: template as GNU coreutils does.

from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase


class MktempTests(ShellSessionTestCase):
    def test_creates_an_empty_private_file(self) -> None:
        output = self._run("x=$(mktemp); echo $x; ls -l $x")
        name, listing = output.splitlines()
        self.assertRegex(name, rb"^/tmp/tmp\.[A-Za-z0-9]{10}$")
        self.assertRegex(listing, rb"^-rw------- 1 root root 0 .+ " + name + rb"$")
        self.assertEqual(self._run("echo hi > $x; cat $x"), b"hi\n")
        self.assertNotEqual(self._run("mktemp"), name + b"\n")

    def test_creates_a_directory(self) -> None:
        output = self._run("d=$(mktemp -d); ls -ld $d; touch $d/f; ls $d")
        self.assertRegex(output, rb"^drwx------ .+ /tmp/tmp\.[A-Za-z0-9]{10}\nf\n$")

    def test_where_and_how_it_is_named(self) -> None:
        for arguments, pattern in (
            ("/tmp/abc.XXXXXX", rb"/tmp/abc\.\w{6}"),
            ("abc.XXX", rb"abc\.\w{3}"),
            ("-p /var/tmp", rb"/var/tmp/tmp\.\w{10}"),
            ("--tmpdir=/var/tmp x.XXXX", rb"/var/tmp/x\.\w{4}"),
            ("--tmpdir x.XXXX", rb"/tmp/x\.\w{4}"),
            ("-d -t x-XXXXX", rb"/tmp/x-\w{5}"),
            ("--suffix=.sh", rb"/tmp/tmp\.\w{10}\.sh"),
            ("/tmp/aXXXXb.sh", rb"/tmp/a\w{4}b\.sh"),
        ):
            with self.subTest(arguments=arguments):
                output = self._run(f"mktemp {arguments}")
                self.assertRegex(output, rb"^" + pattern + rb"\n$")
        self.assertTrue(
            self._run("TMPDIR=/var/tmp mktemp").startswith(b"/var/tmp/tmp.")
        )

    def test_dry_run_creates_nothing(self) -> None:
        self.assertIn(b"cannot access", self._run("ls $(mktemp -u)"))

    def test_errors(self) -> None:
        hint = b"Try 'mktemp --help' for more information.\n"
        for arguments, message in (
            ("foo.XX", b"too few X's in template 'foo.XX'\n"),
            ("a.XXX b.XXX", b"too many templates\n" + hint),
            ("-z", b"invalid option -- 'z'\n" + hint),
            ("--nope", b"unrecognized option '--nope'\n" + hint),
            (
                "/no/x.XXX",
                b"failed to create file via template '/no/x.XXX': "
                b"No such file or directory\n",
            ),
            (
                "-d /no/x.XXX",
                b"failed to create directory via template '/no/x.XXX': "
                b"No such file or directory\n",
            ),
            (
                "-t /tmp/x.XXX",
                b"invalid template, '/tmp/x.XXX', contains directory separator\n",
            ),
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(
                    self._run(f"mktemp {arguments}; echo $?"),
                    b"mktemp: " + message + b"1\n",
                )
        self.assertEqual(self._run("mktemp -q /no/x.XXX; echo $?"), b"1\n")
