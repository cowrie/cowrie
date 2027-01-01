# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: "." and "source" must run a file, and "eval" its arguments, in the
# ABOUTME: shell that calls them, with bash's errors.

from __future__ import annotations

from cowrie.test.shell_session import ShellSessionTestCase


class SourceTests(ShellSessionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self._run(
            r"printf 'echo hi $1 $#\nV=7\nnosuchcmd\nreturn 3\necho never\n' > /tmp/s.sh"
        )

    def test_runs_in_this_shell(self) -> None:
        for name in (".", "source", "command ."):
            with self.subTest(name=name):
                self._run("unset V")
                self.assertEqual(
                    self._run(f"{name} /tmp/s.sh x y; echo $? $V $#"),
                    b"hi x 2\n-bash: nosuchcmd: command not found\n3 7 0\n",
                )

    def test_without_arguments_keeps_the_positional_parameters(self) -> None:
        self._run("printf 'echo $1; set -- new' > /tmp/p.sh")
        self.assertEqual(self._run("set -- old; . /tmp/p.sh; echo $1"), b"old\nnew\n")

    def test_errors_in_a_script_name_the_file(self) -> None:
        self.assertEqual(
            self._run("bash -c '. /tmp/s.sh; nosuch'"),
            b"hi 0\n/tmp/s.sh: line 3: nosuchcmd: command not found\n"
            b"bash: line 1: nosuch: command not found\n",
        )

    def test_syntax_error(self) -> None:
        self._run(r"printf 'echo a\nfor do\necho b\n' > /tmp/bad.sh")
        message = (
            b"/tmp/bad.sh: line 3: syntax error near unexpected token `echo'\n%b"
            b"/tmp/bad.sh: line 3: `echo b'\n2\n"
        )
        self.assertEqual(
            self._run(". /tmp/bad.sh; echo $?"),
            b"a\n-bash: " + message % b"-bash: ",
        )
        self.assertEqual(
            self._run("bash -c '. /tmp/bad.sh; echo $?'"), b"a\n" + message % b""
        )

    def test_missing_file_directory_and_binary(self) -> None:
        self._run(r"printf '\x7fELF\x00' > /tmp/elf")
        for line, output in (
            (". /tmp/no", b"-bash: /tmp/no: No such file or directory\n1\n"),
            ("source no", b"-bash: no: No such file or directory\n1\n"),
            (". /tmp", b"-bash: .: /tmp: is a directory\n1\n"),
            (". /tmp/elf", b"-bash: .: /tmp/elf: cannot execute binary file\n126\n"),
            (
                "source",
                b"-bash: source: filename argument required\n"
                b"source: usage: source filename [arguments]\n2\n",
            ),
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(f"{line}; echo $?"), output)

    def test_name_without_a_slash_is_found_in_the_working_directory(self) -> None:
        self._run("echo 'echo found' > here.sh")
        self.assertEqual(self._run(". here.sh"), b"found\n")

    def test_empty_file_succeeds(self) -> None:
        self._run("touch /tmp/empty")
        self.assertEqual(self._run("false; . /tmp/empty; echo $?"), b"0\n")

    def test_redirection_holds_for_the_file_only(self) -> None:
        self.assertEqual(self._run(". /tmp/s.sh > /tmp/o 2>&1; echo after"), b"after\n")
        self.assertEqual(
            self._run("cat /tmp/o"), b"hi 0\n-bash: nosuchcmd: command not found\n"
        )

    def test_break_leaves_the_loop_around_it(self) -> None:
        self._run("echo break > /tmp/b.sh")
        self.assertEqual(
            self._run("for i in 1 2; do echo $i; . /tmp/b.sh; done; . /tmp/s.sh 2>&-"),
            b"1\nhi 0\n",
        )

    def test_exit_ends_the_shell(self) -> None:
        self._run("echo 'exit 5' > /tmp/e.sh")
        self.assertEqual(self._run("bash -c '. /tmp/e.sh; echo no'; echo $?"), b"5\n")

    def test_file_that_reads_itself_ends(self) -> None:
        self._run("echo '. /tmp/self.sh' > /tmp/self.sh")
        self.assertEqual(
            self._run(". /tmp/self.sh; echo $?"),
            b"-bash: .: /tmp/self.sh: maximum source nesting level exceeded\n1\n",
        )
        self.assertEqual(self._run(". /tmp/s.sh 2>/dev/null"), b"hi 0\n")


class EvalTests(ShellSessionTestCase):
    def test_joins_and_runs_its_arguments_here(self) -> None:
        self.assertEqual(self._run('eval "A=1; echo a" "&& echo b"'), b"a\nb\n")
        self.assertEqual(self._run("eval B=2; echo $A $B"), b"1 2\n")

    def test_status(self) -> None:
        self.assertEqual(
            self._run('eval "nosuch"; echo $?'),
            b"-bash: nosuch: command not found\n127\n",
        )
        self.assertEqual(self._run("false; eval; echo $?"), b"0\n")

    def test_return_leaves_the_function_around_it(self) -> None:
        self.assertEqual(
            self._run('f() { eval "return 4"; echo no; }; f; echo $?'), b"4\n"
        )

    def test_syntax_error(self) -> None:
        self.assertEqual(
            self._run('eval "echo )"; echo $?'),
            b"-bash: syntax error near unexpected token `)'\n2\n",
        )
        self.assertEqual(
            self._run("bash -c 'eval \"echo )\"'"),
            b"bash: eval: line 1: syntax error near unexpected token `)'\n"
            b"bash: eval: line 1: `echo )'\n",
        )
