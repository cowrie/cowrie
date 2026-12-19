# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests here-documents (<<EOF, <<-EOF, quoted delimiters) and
# ABOUTME: here-strings, from the parser's body handling to the shell's stdin.

from __future__ import annotations

import base64
import os
import tempfile
import unittest
from unittest import mock

from twisted.internet.protocol import connectionDone

from cowrie.shell import prescan
from cowrie.shell.bashparse import BashParser, Command, SyntaxError_
from cowrie.shell.parser import CommandParser, HereDocBody
from cowrie.shell.prescan import scan
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.configoverride import override_option
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport
from cowrie.test.test_bashparse import FakeContext, evaluate_now
from cowrie.test.test_exec_shell_stdin import start_exec_session

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "
PS2 = b"> "


class HereDocParserTests(unittest.TestCase):
    """The parser lifts the body out and expands it with the command."""

    def setUp(self) -> None:
        self.ctx = FakeContext({"x": "hi", "HOME": "/root"})
        self.parser = BashParser(self.ctx)

    def _tokens(self, text: str) -> list[str]:
        statement = self.parser.parse(text)[0]
        assert isinstance(statement, Command), statement
        return evaluate_now(self.parser, statement)

    def _body(self, text: str) -> HereDocBody:
        tokens = self._tokens(text)
        bodies = [t for t in tokens if isinstance(t, HereDocBody)]
        self.assertEqual(len(bodies), 1, tokens)
        return bodies[0]

    def test_unquoted_delimiter_expands_the_body(self) -> None:
        self.assertEqual(
            self._tokens("cat <<EOF\nhello $x ${x} $(id) `uname`\nEOF\n"),
            ["cat", "hello hi hi <id> <uname>\n"],
        )
        self.assertEqual(self.ctx.substitutions, ["id", "uname"])

    def test_quoted_delimiters_keep_the_body_literal(self) -> None:
        for opener in ("<<'EOF'", '<<"EOF"', "<<\\EOF", '<<E"O"F', "<< 'EOF'"):
            with self.subTest(opener=opener):
                self.assertEqual(
                    self._tokens(f"cat {opener}\n$x $(id) \\$x\nEOF\n"),
                    ["cat", "$x $(id) \\$x\n"],
                )
        self.assertEqual(self.ctx.substitutions, [])

    def test_backslash_rules_in_an_expanded_body(self) -> None:
        # \$ \` \\ lose the backslash, \<newline> joins lines, others stay.
        self.assertEqual(
            self._body("cat <<EOF\n\\$x \\`a\\` \\\\ \\a \\\ncont\nEOF\n"),
            "$x `a` \\ \\a cont\n",
        )

    def test_dash_strips_leading_tabs(self) -> None:
        self.assertEqual(
            self._body("cat <<-EOF\n\t\tone\n\t  two\n\tEOF\n"), "one\n  two\n"
        )

    def test_several_heredocs_each_get_their_body(self) -> None:
        self.assertEqual(
            self._tokens("cat <<A <<B\nfirst\nA\nsecond\nB\n"),
            ["cat", "first\n", "second\n"],
        )
        _, ops = CommandParser().parse_redirections(
            self._tokens("cat <<A <<B\nfirst\nA\nsecond\nB\n")
        )
        self.assertEqual([op["data"] for op in ops], [b"first\n", b"second\n"])

    def test_fd_on_the_operator(self) -> None:
        body = self._body("cat 3<<EOF\nx\nEOF\n")
        self.assertEqual(body.fd, 3)
        self.assertEqual(self._body("cat <<EOF\nx\nEOF\n").fd, 0)
        _, ops = CommandParser().parse_redirections([body])
        self.assertEqual(ops, [{"type": "heredoc", "fd": 3, "data": b"x\n"}])

    def test_operator_without_a_word_is_a_syntax_error(self) -> None:
        self.assertEqual(
            self.parser.parse("echo 1 <<\n"),
            [SyntaxError_(token="newline", lineno=1)],
        )
        self.assertEqual(
            self.parser.parse("echo 1 << ; echo 2"),
            [SyntaxError_(token=";", lineno=1)],
        )

    def test_newline_inside_a_quoted_word_does_not_start_the_body(self) -> None:
        # The body starts after the newline that ends the command line, not
        # one inside a word on it.
        for word in ('"x\ny"', "'x\ny'"):
            with self.subTest(word=word):
                self.assertEqual(
                    self._tokens(f"cat <<EOF {word}\nbody\nEOF\n"),
                    ["cat", "body\n", "x\ny"],
                )

    def test_line_numbers_count_the_body(self) -> None:
        statements = self.parser.parse("cat <<EOF\none\ntwo\nEOF\necho after\n")
        self.assertEqual(
            [s.lineno for s in statements if isinstance(s, Command)], [1, 5]
        )

    def test_body_lines_are_not_left_in_the_stripped_text(self) -> None:
        # A body is lifted out with its lines: blank lines would cost the
        # grammar as much as text. line_gaps keeps the line numbering.
        scanned = scan("cat <<E\na\nb\nE\necho x\n", max_heredoc=1000)
        self.assertEqual(scanned.stripped, "cat <<E\necho x\n")
        self.assertEqual(scanned.line_gaps, [(2, 3)])
        scanned = scan("cat <<A <<B\na\nA\nb\nc\nB\nz\n", max_heredoc=1000)
        self.assertEqual(scanned.stripped, "cat <<A <<B\nz\n")
        self.assertEqual(scanned.line_gaps, [(2, 2), (2, 5)])

    def test_bodies_of_one_text_share_max_heredoc(self) -> None:
        # The limit covers all bodies of the text together, as it does for
        # input fed to the shell line by line.
        first = ("a" * 49 + "\n") * 2
        scanned = scan(f"cat <<A; cat <<B\n{first}A\nbbbb\nB\n", max_heredoc=100)
        bodies = [h.body for h in scanned.heredocs.values()]
        self.assertEqual(bodies, [first, ""])
        self.assertTrue(scanned.truncated)

    def test_line_numbers_after_a_large_body(self) -> None:
        body = "x\n" * 500
        statements = self.parser.parse(f"cat <<EOF\n{body}EOF\necho a\n\necho b\n")
        self.assertEqual(
            [s.lineno for s in statements if isinstance(s, Command)], [1, 503, 505]
        )
        error = self.parser.parse(f"cat <<EOF\n{body}EOF\n)\n")[-1]
        assert isinstance(error, SyntaxError_)
        self.assertEqual(error.lineno, 503)
        # bash names the line after the last one holding anything.
        error = self.parser.parse(f"cat <<EOF\n{body}EOF\nif true; then\n")[-1]
        assert isinstance(error, SyntaxError_)
        self.assertTrue(error.incomplete)
        self.assertEqual(error.lineno, 504)

    def test_line_numbers_count_a_multi_line_arithmetic_expansion(self) -> None:
        # bash 5.3 warns "here-document at line 4" for this script.
        for text in (
            "echo $((\n1<<3\n))\ncat <<EOF\nbody\n",
            'echo "$((\n1<<3\n))"\ncat <<EOF\nbody\n',
        ):
            with self.subTest(text=text):
                marker = self.parser.parse(text)[-1]
                assert isinstance(marker, SyntaxError_)
                self.assertEqual(
                    [(h.delimiter, h.lineno) for h in marker.heredocs], [("EOF", 4)]
                )

    def test_body_inside_command_substitution(self) -> None:
        self.assertEqual(
            self._tokens("echo $(cat <<EOF\ninner\nEOF\n) after"),
            ["echo", "<cat", "<<EOF", "inner", "EOF>", "after"],
        )
        self.assertEqual(self.ctx.substitutions, ["cat <<EOF\ninner\nEOF\n"])

    def test_unterminated_body_is_an_incomplete_marker(self) -> None:
        for text in ("cat <<EOF", "cat <<EOF\n", "cat <<EOF\npartial\n"):
            with self.subTest(text=text):
                statements = self.parser.parse(text)
                marker = statements[-1]
                assert isinstance(marker, SyntaxError_)
                self.assertTrue(marker.incomplete)
                self.assertEqual(marker.opener, "heredoc")
                self.assertEqual(
                    [(h.delimiter, h.lineno, h.terminated) for h in marker.heredocs],
                    [("EOF", 1, False)],
                )
        command = self.parser.parse("cat <<EOF\npartial\n")[0]
        assert isinstance(command, Command)
        self.assertEqual(evaluate_now(self.parser, command), ["cat", "partial\n"])

    def test_here_string(self) -> None:
        self.assertEqual(self._tokens('cat <<< "a $x"'), ["cat", "a hi\n"])
        self.assertEqual(self._body("cat 3<<<word").fd, 3)
        self.assertEqual(self._tokens("cat <<<$unset"), ["cat", "\n"])


class HereDocShellTests(unittest.TestCase):
    """The body reaches the command's stdin, line by line at the prompt."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        return output

    def feed(self, *lines: bytes) -> bytes:
        """Feed lines, asserting the `> ` prompt after each but the last, and
        return the output of the last."""
        for line in lines[:-1]:
            self.assertEqual(self.line(line), PS2, line)
        return self.line(lines[-1])

    def test_cat_reads_the_body(self) -> None:
        self.assertEqual(
            self.feed(b"cat <<EOF", b"hello $HOME", b"EOF"), b"hello /root\n" + PROMPT
        )

    def test_quoted_delimiter_is_literal(self) -> None:
        self.assertEqual(
            self.feed(b"cat <<'EOF'", b"hello $HOME", b"EOF"), b"hello $HOME\n" + PROMPT
        )

    def test_delimiter_must_match_exactly(self) -> None:
        self.assertEqual(
            self.feed(b"cat <<EOF", b"EOF ", b" EOF", b"eof", b"EOF"),
            b"EOF \n EOF\neof\n" + PROMPT,
        )

    def test_body_to_a_file(self) -> None:
        self.assertEqual(self.feed(b"cat > hd.txt <<EOF", b"filed", b"EOF"), PROMPT)
        self.assertEqual(self.line(b"cat hd.txt"), b"filed\n" + PROMPT)

    def test_body_through_a_pipe(self) -> None:
        self.assertEqual(
            self.feed(b"cat <<EOF | tr a-z A-Z", b"hi", b"EOF"), b"HI\n" + PROMPT
        )

    def test_inside_compound_commands(self) -> None:
        self.assertEqual(
            self.feed(b"if true; then cat <<EOF", b"in if", b"EOF", b"fi"),
            b"in if\n" + PROMPT,
        )
        self.assertEqual(
            self.feed(b"for i in 1 2; do cat <<EOF", b"n=$i", b"EOF", b"done"),
            b"n=1\nn=2\n" + PROMPT,
        )

    def test_on_a_group(self) -> None:
        self.assertEqual(
            self.feed(b"{ cat; } <<EOF", b"grouped", b"EOF"), b"grouped\n" + PROMPT
        )
        self.assertEqual(self.feed(b"( cat ) <<EOF", b"sub", b"EOF"), b"sub\n" + PROMPT)

    def test_in_a_substitution(self) -> None:
        self.assertEqual(
            self.feed(b"x=$(cat <<EOF", b"inner", b"EOF", b"); echo [$x]"),
            b"[inner]\n" + PROMPT,
        )

    def test_here_string(self) -> None:
        self.assertEqual(self.line(b"cat <<< 'here string'"), b"here string\n" + PROMPT)

    def test_left_shift_runs_instead_of_starting_a_body(self) -> None:
        # A "<<" inside $((...)) is a left shift. Taken for the here-document
        # operator it leaves the shell collecting a body that never ends, so
        # the session stops answering, which fingerprints the honeypot.
        self.assertEqual(self.line(b"echo $((1<<3))"), b"8\n" + PROMPT)
        self.assertEqual(self.line(b'echo "$((1<<3))"'), b"8\n" + PROMPT)
        self.assertEqual(self.line(b"x=5; echo $((x<<2))"), b"20\n" + PROMPT)
        self.assertEqual(self.line(b"echo $(( (1<<3) + 1 ))"), b"9\n" + PROMPT)
        self.assertEqual(self.line(b"echo $(( $((1<<2)) << 1 ))"), b"8\n" + PROMPT)
        self.assertEqual(
            self.line(b"echo $((1<<3)) and $((1>>1))"), b"8 and 0\n" + PROMPT
        )

    def test_a_heredoc_after_a_shift_on_the_same_line(self) -> None:
        self.assertEqual(
            self.feed(b"echo $((1<<2)); cat <<EOF", b"body", b"EOF"),
            b"4\nbody\n" + PROMPT,
        )
        self.assertEqual(
            self.feed(b"cat <<EOF", b"n=$((1<<3))", b"EOF"), b"n=8\n" + PROMPT
        )

    def test_substitution_of_a_subshell_is_still_a_substitution(self) -> None:
        # No "))" closes this "$((", so it is $( (echo a); (echo b) ).
        self.assertEqual(self.line(b"echo $((echo a); (echo b))"), b"a b\n" + PROMPT)

    def test_bash_reads_a_script_from_a_heredoc(self) -> None:
        self.assertEqual(
            self.feed(b"bash <<EOF", b"echo from inner \\$HOME", b"EOF"),
            b"from inner /root\n" + PROMPT,
        )

    def test_ctrl_d_in_the_body_warns_and_runs(self) -> None:
        self.feed(b"cat <<EOF", b"partial", b"")
        self.tr.clear()
        self.proto.handle_CTRL_D()
        self.assertEqual(
            self.tr.value(),
            b"-bash: warning: here-document at line 1 delimited by end-of-file "
            b"(wanted `EOF')\npartial\n\n" + PROMPT,
        )
        self.assertEqual(self.line(b"echo rc=$?"), b"rc=0\n" + PROMPT)

    def test_body_beyond_max_heredoc_size_is_truncated(self) -> None:
        override_option(self, "shell", "max_heredoc_size", "10")
        self.assertEqual(
            self.feed(b"cat <<EOF", b"aaaa", b"bbbb", b"cccc", b"EOF"),
            b"aaaa\nbbbb\n" + PROMPT,
        )
        self.assertEqual(self.line(b"echo next"), b"next\n" + PROMPT)

    def payload(self, nlines: int) -> tuple[bytes, list[bytes]]:
        """Raw bytes and their base64 as 76-column lines, as a dropper sends
        them."""
        raw = bytes(range(256)) * (57 * nlines // 256 + 1)
        raw = raw[: 57 * nlines]
        encoded = base64.b64encode(raw)
        return raw, [encoded[i : i + 76] for i in range(0, len(encoded), 76)]

    def test_large_body_is_read_in_one_parse(self) -> None:
        # Far past max_input_size (16384) and max_input_size's worth of
        # lines: the body is buffered until the delimiter, not parsed again
        # with every line.
        raw, lines = self.payload(1500)
        self.assertGreater(sum(len(line) + 1 for line in lines), 100000)
        real_parse = BashParser.parse
        with mock.patch.object(
            BashParser, "parse", autospec=True, side_effect=real_parse
        ) as parse:
            self.assertEqual(
                self.feed(b"base64 -d > big.bin << '__B64__'", *lines, b"__B64__"),
                PROMPT,
            )
        self.assertLessEqual(parse.call_count, 3)
        self.assertIn(f" root {len(raw)} ".encode(), self.line(b"ls -l big.bin"))
        self.assertEqual(self.line(b"echo next"), b"next\n" + PROMPT)

    def test_large_body_in_a_substitution_is_read_in_one_parse(self) -> None:
        # The open "$(" is what the input still needs first, but the body
        # inside it is buffered all the same.
        raw, lines = self.payload(1500)
        real_parse = BashParser.parse
        with mock.patch.object(
            BashParser, "parse", autospec=True, side_effect=real_parse
        ) as parse:
            self.feed(b"x=$(base64 -d << '__B64__' | wc -c", *lines, b"__B64__")
            self.assertEqual(self.line(b")"), PROMPT)
        self.assertLessEqual(parse.call_count, 4)
        self.assertEqual(self.line(b"echo $x"), f"{len(raw)}\n".encode() + PROMPT)

    def test_large_body_in_an_open_compound_is_read_in_one_parse(self) -> None:
        # The grammar, not the scanner, sees that an "if", a loop or a
        # function is still open; the body inside is buffered all the same.
        raw, lines = self.payload(1500)
        real_parse = BashParser.parse
        for opening, closing in (
            (b"if true; then", b"fi"),
            (b"for i in 1; do", b"done"),
            (b"f() {", b"}; f"),
        ):
            with self.subTest(opening=opening):
                self.line(b"rm -f out.bin")
                with mock.patch.object(
                    BashParser, "parse", autospec=True, side_effect=real_parse
                ) as parse:
                    self.feed(opening, b"base64 -d > out.bin << 'E'", *lines, b"E")
                    self.assertEqual(self.line(closing), PROMPT)
                self.assertLessEqual(parse.call_count, 5)
                self.assertIn(
                    f" root {len(raw)} ".encode(), self.line(b"ls -l out.bin")
                )

    def test_a_line_after_a_large_body_scans_the_input_once(self) -> None:
        # Each line of an open construct is parsed with all the lines before
        # it; the size check and the parse share one scan of them.
        self.feed(b"if true; then", b"cat <<E >/dev/null", *[b"y" * 76] * 1000, b"E")
        with mock.patch.object(
            prescan._Scanner, "run", autospec=True, side_effect=prescan._Scanner.run
        ) as run:
            self.assertEqual(self.line(b":"), PS2)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(self.line(b"fi"), PROMPT)

    def test_bodies_inside_open_groups(self) -> None:
        # bash: a ")" in a body does not close the "$(", and a line inside a
        # quote that spans lines is no body line, even when it reads like
        # the delimiter.
        self.feed(b"x=$(cat <<E", b"a)b", b"E", b")")
        self.assertEqual(self.line(b'echo "[$x]"'), b"[a)b]\n" + PROMPT)
        self.assertEqual(
            self.feed(b"( cat <<E", b"in group", b"E", b")"), b"in group\n" + PROMPT
        )
        self.assertEqual(
            self.feed(b'cat <<E "x', b"E", b'"', b"body", b"E"),
            b"cat: x\nE\n: No such file or directory\n" + PROMPT,
        )

    def test_body_does_not_count_against_max_input_size(self) -> None:
        override_option(self, "shell", "max_input_size", "100")
        body = [b"y" * 60] * 5
        self.assertEqual(
            self.feed(b"cat <<EOF", *body, b"EOF"), b"\n".join(body) + b"\n" + PROMPT
        )

    def test_commands_around_a_body_still_count(self) -> None:
        override_option(self, "shell", "max_input_size", "100")
        output = self.feed(
            b"if true; then", b"cat <<EOF", b"body", b"EOF", b"echo " + b"A" * 100
        )
        self.assertIn(b"syntax error", output)
        self.assertNotIn(b"AAAA", output)
        self.assertEqual(self.line(b"echo alive"), b"alive\n" + PROMPT)

    def test_body_buffer_is_bounded_by_max_heredoc_size(self) -> None:
        override_option(self, "shell", "max_heredoc_size", "200")
        self.line(b"cat <<EOF")
        for _ in range(1000):
            self.proto.lineReceived(b"z" * 49)
        shell = self.proto.cmdstack[-1]
        self.assertLess(len(shell._pending.lines), 10)
        # 50 characters a line: four fit in 200.
        self.assertEqual(shell._pending.heredoc_dropped, 996)
        self.tr.clear()
        self.proto.lineReceived(b"EOF")
        self.assertEqual(self.tr.value(), (b"z" * 49 + b"\n") * 4 + PROMPT)
        self.assertEqual(shell._pending.heredoc_dropped, 0)
        self.assertEqual(self.line(b"echo next"), b"next\n" + PROMPT)

    def test_bodies_of_one_input_share_max_heredoc_size(self) -> None:
        # One line can open many here-documents: their bodies together are
        # held to max_heredoc_size, or the buffer would grow with each one.
        override_option(self, "shell", "max_heredoc_size", "200")
        line = b"z" * 49
        self.assertEqual(
            self.feed(b"cat <<A; cat <<B", *[line] * 3, b"A", *[line] * 3, b"B"),
            (line + b"\n") * 4 + PROMPT,
        )
        self.line(b"cat <<A <<B <<C <<D")
        for delimiter in (b"A", b"B", b"C"):
            for _ in range(1000):
                self.proto.lineReceived(line)
            self.proto.lineReceived(delimiter)
        shell = self.proto.cmdstack[-1]
        self.assertLess(len(shell._pending.lines), 10)
        self.tr.clear()
        self.proto.lineReceived(b"D")
        self.assertEqual(self.tr.value(), PROMPT)
        self.assertEqual(self.line(b"echo next"), b"next\n" + PROMPT)

    def test_delimiters_of_several_heredocs_are_awaited_in_turn(self) -> None:
        self.assertEqual(
            self.feed(b"cat <<A <<B", b"a1", b"B", b"A", b"b1", b"B"),
            b"b1\n" + PROMPT,
        )
        self.assertEqual(
            self.feed(b"cat <<A; cat <<B", b"a1", b"A", b"b1", b"B"),
            b"a1\nb1\n" + PROMPT,
        )

    def test_dash_delimiter_may_be_indented_with_tabs(self) -> None:
        self.assertEqual(
            self.feed(b"cat <<-EOF", b"\t\tbody", b"\t EOF", b"\t\tEOF"),
            b"body\n EOF\n" + PROMPT,
        )

    def test_ctrl_c_in_the_body_forgets_it(self) -> None:
        self.feed(b"cat <<EOF", b"partial")
        self.tr.clear()
        self.proto.handle_CTRL_C()
        self.assertEqual(self.tr.value(), b"^C\n" + PROMPT)
        self.assertEqual(self.line(b"echo hi"), b"hi\n" + PROMPT)

    def test_ctrl_d_after_a_large_body_is_bounded_too(self) -> None:
        override_option(self, "shell", "max_input_size", "100")
        self.feed(b"cat <<EOF", *([b"y" * 60] * 5))
        self.tr.clear()
        self.proto.handle_CTRL_D()
        self.assertIn(b"warning: here-document", self.tr.value())
        self.assertEqual(self.line(b"echo hi"), b"hi\n" + PROMPT)

    def test_body_inside_an_open_construct(self) -> None:
        self.assertEqual(
            self.feed(b"if true; then", b"cat <<EOF", b"in if", b"EOF", b"fi"),
            b"in if\n" + PROMPT,
        )

    def test_whole_text_warns_with_the_last_line(self) -> None:
        self.assertEqual(
            self.line(b"bash -c 'cat <<EOF\nhi'"),
            b"bash: line 2: warning: here-document at line 1 delimited by "
            b"end-of-file (wanted `EOF')\nhi\n" + PROMPT,
        )
        self.line(b"printf 'echo s\\ncat <<EOF\\nin script\\n' > hd.sh")
        self.assertEqual(
            self.line(b"bash hd.sh"),
            b"s\nhd.sh: line 3: warning: here-document at line 2 delimited by "
            b"end-of-file (wanted `EOF')\nin script\n" + PROMPT,
        )


class HereDocExecTests(unittest.TestCase):
    """`ssh host bash` fed a heredoc over the channel."""

    def test_body_over_the_channel(self) -> None:
        lsp, out, ended = start_exec_session(b"bash")
        self.addCleanup(lsp.connectionLost, connectionDone)
        lsp.dataReceived(b"cat <<EOF\nline one\nEOF\necho rc=$?\n")
        self.assertEqual(bytes(out), b"line one\nrc=0\n")
        self.assertEqual(ended, {})
        lsp.eofReceived()
        self.assertEqual(ended.get("code"), 0)

    def test_large_body_over_the_channel(self) -> None:
        lsp, out, _ended = start_exec_session(b"bash")
        self.addCleanup(lsp.connectionLost, connectionDone)
        encoded = base64.b64encode(bytes(range(256)) * 400)
        lines = [encoded[i : i + 76] for i in range(0, len(encoded), 76)]
        self.assertGreater(len(encoded), 100000)
        lsp.dataReceived(b"base64 -d > big.bin << EOF\n")
        for line in lines:
            lsp.dataReceived(line + b"\n")
        lsp.dataReceived(b"EOF\nls -l big.bin\n")
        self.assertIn(b" root 102400 ", bytes(out))

    def test_eof_in_the_body_warns_and_runs(self) -> None:
        lsp, out, ended = start_exec_session(b"bash")
        self.addCleanup(lsp.connectionLost, connectionDone)
        lsp.dataReceived(b"cat <<EOF\nhi\n")
        lsp.eofReceived()
        self.assertEqual(
            bytes(out),
            b"bash: line 2: warning: here-document at line 1 delimited by "
            b"end-of-file (wanted `EOF')\nhi\n",
        )
        self.assertEqual(ended.get("code"), 0)


if __name__ == "__main__":
    unittest.main()
