# SPDX-FileCopyrightText: 2026 RLalithSeeker
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for md5sum and the sha*sum commands: the digests they print
# ABOUTME: and what --check says about good, changed, missing and unreadable files.

from __future__ import annotations

from unittest.mock import patch

from cowrie.test.shell_session import PROMPT, ShellSessionTestCase

HI = b"764efa883dda1e11db47671c4a3bbd9e"
EMPTY = b"d41d8cd98f00b204e9800998ecf8427e"
ZERO = "0" * 32


class ChecksumTests(ShellSessionTestCase):
    def test_digests(self) -> None:
        for command, digest in (
            ("md5sum", b"900150983cd24fb0d6963f7d28e17f72"),
            ("sha1sum", b"a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                "sha224sum",
                b"23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7",
            ),
            (
                "sha256sum",
                b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "sha384sum",
                b"cb00753f45a35e8bb5a03d699ac65007272c32ab0eded163"
                b"1a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7",
            ),
            (
                "sha512sum",
                b"ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                b"2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
            ),
        ):
            with self.subTest(command):
                self.assertEqual(
                    self._run(f"printf abc | {command}"), digest + b"  -\n"
                )
                self.assertEqual(
                    self._run(f"printf abc | /usr/bin/{command} -"), digest + b"  -\n"
                )

    def test_output_formats(self) -> None:
        self._run("echo hi > /tmp/f")
        for options, expected in (
            ("", HI + b"  /tmp/f\n"),
            ("-t", HI + b"  /tmp/f\n"),
            ("-b", HI + b" */tmp/f\n"),
            ("-z", HI + b"  /tmp/f\0"),
            ("--tag", b"MD5 (/tmp/f) = " + HI + b"\n"),
        ):
            with self.subTest(options):
                self.assertEqual(self._run(f"md5sum {options} /tmp/f"), expected)

    def test_unreadable_operands_do_not_stop_the_others(self) -> None:
        self.assertEqual(
            self._run("md5sum /nofile /tmp /dev/null; echo $?"),
            b"md5sum: /nofile: No such file or directory\n"
            b"md5sum: /tmp: Is a directory\n" + EMPTY + b"  /dev/null\n1\n",
        )

    def test_typed_input_is_read_until_end_of_file(self) -> None:
        self._run("md5sum")
        self.proto.lineReceived(b"hi")
        self.tr.clear()
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), HI + b"  -\n" + PROMPT)

    def test_check_accepts_both_formats(self) -> None:
        self._run("echo hi > /tmp/f")
        for options in ("", "-b", "--tag"):
            with self.subTest(options):
                self.assertEqual(
                    self._run(f"md5sum {options} /tmp/f | md5sum -c; echo $?"),
                    b"/tmp/f: OK\n0\n",
                )

    def test_escaped_file_names(self) -> None:
        for name, escaped in (
            ("a\\b", b"a\\\\b"),
            ("n\nl", b"n\\nl"),
            ("c\rr", b"c\\rr"),
        ):
            with self.subTest(name):
                self.proto.fs.mkfile(f"/tmp/{name}", 0, 0, 0, 0o100644)
                quoted = f'"$(printf "/tmp/{name.encode("unicode_escape").decode()}")"'
                if name == "a\\b":
                    quoted = "'/tmp/a\\b'"
                path = b"/tmp/" + escaped
                for options, expected in (
                    ("", b"\\" + EMPTY + b"  " + path + b"\n"),
                    ("--tag", b"\\MD5 (" + path + b") = " + EMPTY + b"\n"),
                    ("-z", EMPTY + b"  /tmp/" + name.encode() + b"\0"),
                ):
                    self.assertEqual(self._run(f"md5sum {options} {quoted}"), expected)
                for options in ("", "--tag"):
                    self.assertEqual(
                        self._run(f"md5sum {options} {quoted} | md5sum -c; echo $?"),
                        b"\\" + path + b": OK\n0\n",
                    )

    def test_check_with_a_wrong_escape(self) -> None:
        self.assertEqual(
            self._run(f"echo '\\{ZERO}  a\\q' | md5sum -c; echo $?"),
            b"md5sum: 'standard input': "
            b"no properly formatted checksum lines found\n1\n",
        )

    def test_check_reports_each_problem(self) -> None:
        self._run("echo hi > /tmp/f")
        self._run(
            f"printf 'x\\n{ZERO}  /tmp/f\\n{ZERO}  /nofile\\n\\n# y\\nz\\n' > /tmp/s"
        )
        self.assertEqual(
            self._run("md5sum -c /tmp/s; echo $?"),
            b"/tmp/f: FAILED\n"
            b"md5sum: /nofile: No such file or directory\n"
            b"/nofile: FAILED open or read\n"
            b"md5sum: WARNING: 2 lines are improperly formatted\n"
            b"md5sum: WARNING: 1 listed file could not be read\n"
            b"md5sum: WARNING: 1 computed checksum did NOT match\n"
            b"1\n",
        )

    def test_check_options(self) -> None:
        self._run("echo hi > /tmp/f")
        self._run("md5sum /tmp/f > /tmp/s; echo x >> /tmp/s")
        malformed = b"md5sum: WARNING: 1 line is improperly formatted\n"
        for options, expected in (
            ("--status", b"0\n"),
            ("--quiet", malformed + b"0\n"),
            ("--strict", b"/tmp/f: OK\n" + malformed + b"1\n"),
            (
                "-w",
                b"/tmp/f: OK\n"
                b"md5sum: /tmp/s: 2: improperly formatted MD5 checksum line\n"
                + malformed
                + b"0\n",
            ),
        ):
            with self.subTest(options):
                self.assertEqual(
                    self._run(f"md5sum -c {options} /tmp/s; echo $?"), expected
                )

    def test_check_ignores_missing_files(self) -> None:
        self.assertEqual(
            self._run(f"echo '{ZERO}  /nofile' | md5sum -c --ignore-missing; echo $?"),
            b"md5sum: 'standard input': no file was verified\n1\n",
        )

    def test_check_without_a_checksum_line(self) -> None:
        self.assertEqual(
            self._run("echo x | sha256sum -c; echo $?"),
            b"sha256sum: 'standard input': "
            b"no properly formatted checksum lines found\n1\n",
        )

    def test_check_with_a_file_name_that_is_not_utf8(self) -> None:
        self._run(f"printf '{ZERO}  /a\\377\\n' > /tmp/s")
        output = self._run("md5sum -c /tmp/s; echo $?")
        self.assertIn(b"FAILED open or read\n", output)
        self.assertTrue(output.endswith(b"\n1\n"), output)

    def test_check_reads_a_file_named_many_times_once(self) -> None:
        self._run("echo hi > /tmp/f")
        self._run("md5sum /tmp/f /tmp/f /tmp/../tmp/f > /tmp/s")
        with patch.object(
            self.proto.fs, "file_contents", wraps=self.proto.fs.file_contents
        ) as file_contents:
            self.assertEqual(
                self._run("md5sum -c /tmp/s"),
                b"/tmp/f: OK\n/tmp/f: OK\n/tmp/../tmp/f: OK\n",
            )
        paths = [call.args[0] for call in file_contents.call_args_list]
        self.assertEqual(paths.count("/tmp/f"), 1)

    def test_wrong_options(self) -> None:
        for options, message in (
            ("--foo", b"unrecognized option '--foo'"),
            ("-x", b"invalid option -- 'x'"),
            ("--tag -t", b"--tag does not support --text mode"),
            (
                "--quiet",
                b"the --quiet option is meaningful only when verifying checksums",
            ),
            (
                "-c --tag",
                b"the --tag option is meaningless when verifying checksums",
            ),
        ):
            with self.subTest(options):
                self.assertEqual(
                    self._run(f"md5sum {options} /dev/null; echo $?"),
                    b"md5sum: "
                    + message
                    + b"\nTry 'md5sum --help' for more information.\n1\n",
                )
