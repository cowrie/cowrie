# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Shell error messages must carry the prefix bash uses for each kind of
# ABOUTME: shell: "-bash:" at a login prompt, "bash: line N:" for -c and exec.

from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.insults import insults
from cowrie.shell import protocol
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.eventcapture import CaptureSink, make_exec_transport
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


def run_exec(cmd: bytes) -> bytes:
    """Run ``cmd`` as an SSH exec command and return the channel output,
    stdout and stderr together in the order written."""
    out = bytearray()
    transport = make_exec_transport(CaptureSink())
    transport.write = out.extend
    transport.errReceived = out.extend
    lsp = insults.LoggingServerProtocol(
        protocol.HoneyPotExecProtocol, FakeAvatar(FakeServer()), cmd
    )
    # sshd runs `ssh host cmd` without a pty.
    lsp.has_pty = False
    lsp.makeConnection(transport)
    return bytes(out)


class ExecChannelPrefixTests(unittest.TestCase):
    """sshd runs an exec command with `bash -c`: errors name the line."""

    def test_command_not_found(self) -> None:
        self.assertEqual(
            run_exec(b"xxxxxx"), b"bash: line 1: xxxxxx: command not found\n"
        )

    def test_dollar_zero_is_the_name_in_the_errors(self) -> None:
        self.assertEqual(run_exec(b"echo Z:`echo $0`"), b"Z:bash\n")

    def test_errors_name_their_line(self) -> None:
        self.assertEqual(
            run_exec(
                b"echo a\nxxxxxx\n./nope\ncd /nonexist\n"
                b"echo $(yyyyyy)\necho x > /nonexist/f\nprintf '%d' q"
            ),
            b"a\n"
            b"bash: line 2: xxxxxx: command not found\n"
            b"bash: line 3: ./nope: No such file or directory\n"
            b"bash: line 4: cd: /nonexist: No such file or directory\n"
            b"bash: line 5: yyyyyy: command not found\n"
            b"\n"
            b"bash: line 6: /nonexist/f: No such file or directory\n"
            b"bash: line 7: printf: q: invalid number\n"
            b"0",
        )

    def test_syntax_error_quotes_its_line(self) -> None:
        self.assertEqual(
            run_exec(b"echo a\nfi"),
            b"a\n"
            b"bash: -c: line 2: syntax error near unexpected token `fi'\n"
            b"bash: -c: line 2: `fi'\n",
        )

    def test_unexpected_end_of_file_is_on_the_line_after_the_last(self) -> None:
        self.assertEqual(
            run_exec(b"if true"),
            b"bash: -c: line 2: syntax error: unexpected end of file\n",
        )

    def test_unexpected_eof_names_what_is_open(self) -> None:
        self.assertEqual(
            run_exec(b'echo "a'),
            b"bash: -c: line 1: unexpected EOF while looking for matching `\"'\n",
        )
        self.assertEqual(
            run_exec(b"echo $(ls"),
            b"bash: -c: line 2: unexpected EOF while looking for matching `)'\n",
        )

    def test_lines_before_an_unfinished_quote_run(self) -> None:
        # bash runs each complete line before the one the unfinished
        # command starts on, then reports the end of file.
        cases = {
            b'echo a\necho "b': b"a\nbash: -c: line 2: unexpected EOF"
            b" while looking for matching `\"'\n",
            b"echo a\necho $(echo b": b"a\nbash: -c: line 3: unexpected EOF"
            b" while looking for matching `)'\n",
            b"echo a\necho `b": b"a\nbash: -c: line 2: unexpected EOF"
            b" while looking for matching ``'\n",
            b"echo a\n(echo b": b"a\nbash: -c: line 3: syntax error:"
            b" unexpected end of file\n",
            b'echo a\nif true; then\necho "b': b"a\nbash: -c: line 3: unexpected"
            b" EOF while looking for matching `\"'\n",
            b'cat <<E\nx"\nE\necho "b': b'x"\nbash: -c: line 4: unexpected EOF'
            b" while looking for matching `\"'\n",
        }
        for cmd, expected in cases.items():
            with self.subTest(cmd=cmd):
                self.assertEqual(run_exec(cmd), expected)

    def test_line_continued_into_an_unfinished_quote_does_not_run(self) -> None:
        # The unfinished command starts on the earlier line: nothing runs.
        cases = {
            b'echo a; echo "b': 1,
            b'echo a \\\n"b': 2,
            b'echo a &&\necho "b': 2,
            b'echo a ||\n\necho "b': 3,
            b'echo a | \n"b': 2,
        }
        for cmd, line in cases.items():
            with self.subTest(cmd=cmd):
                self.assertEqual(
                    run_exec(cmd),
                    f"bash: -c: line {line}: unexpected EOF while looking for"
                    " matching `\"'\n".encode(),
                )

    def test_line_holding_an_unfinished_compound_does_not_run(self) -> None:
        for cmd in (b"echo a; if true; then\necho b", b"echo a &&\nif true; then"):
            with self.subTest(cmd=cmd):
                self.assertEqual(
                    run_exec(cmd),
                    b"bash: -c: line 3: syntax error: unexpected end of file\n",
                )


class InteractivePrefixTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        self.assertTrue(output.endswith(PROMPT), output)
        return output[: -len(PROMPT)]

    def test_login_shell_builtin_error(self) -> None:
        self.assertEqual(
            self.run_line(b"cd /nonexist"),
            b"-bash: cd: /nonexist: No such file or directory\n",
        )

    def test_bash_c_names_its_line(self) -> None:
        self.assertEqual(
            self.run_line(b"bash -c 'xxxxxx'"),
            b"bash: line 1: xxxxxx: command not found\n",
        )

    def test_c_shell_is_named_as_invoked(self) -> None:
        self.assertEqual(
            self.run_line(b"sh -c 'xxxxxx'"), b"sh: line 1: xxxxxx: command not found\n"
        )
        self.assertEqual(
            self.run_line(b"/bin/bash -c 'xxxxxx'"),
            b"/bin/bash: line 1: xxxxxx: command not found\n",
        )

    def test_bash_c_syntax_error(self) -> None:
        self.assertEqual(
            self.run_line(b"bash -c 'echo a; fi'"),
            b"bash: -c: line 1: syntax error near unexpected token `fi'\n"
            b"bash: -c: line 1: `echo a; fi'\n",
        )

    def test_script_names_itself_and_its_line(self) -> None:
        self.run_line(b"printf 'echo s\\nxxxxxx\\n' > s.sh")
        self.assertEqual(
            self.run_line(b"bash s.sh"),
            b"s\ns.sh: line 2: xxxxxx: command not found\n",
        )
        self.run_line(b"printf '#!/bin/bash\\nzzzz\\n' > t.sh; chmod +x t.sh")
        self.assertEqual(
            self.run_line(b"./t.sh"), b"./t.sh: line 2: zzzz: command not found\n"
        )

    def test_nested_interactive_bash_has_no_line_numbers(self) -> None:
        self.run_line(b"bash")
        self.tr.clear()
        self.proto.lineReceived(b"xxxxxx")
        self.assertEqual(self.tr.value(), b"bash: xxxxxx: command not found\n" + PROMPT)


if __name__ == "__main__":
    unittest.main()
