# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Unit tests for the Lark-based bashparse parser.
# ABOUTME: Covers tokenisation, quoting, redirection, substitution and subshells.

from __future__ import annotations

import time
import unittest
from typing import TYPE_CHECKING, Any
from unittest.mock import patch

from lark import Lark
from twisted.internet.defer import Deferred, ensureDeferred, succeed

from cowrie.shell.bashparse import (
    _GRAMMAR,
    BashParser,
    BraceGroup,
    CaseClause,
    Command,
    ForClause,
    FunctionDef,
    IfClause,
    Negation,
    Pipeline,
    Subshell,
    SyntaxError_,
    WhileClause,
)
from cowrie.shell.matching import MatchBudget

if TYPE_CHECKING:
    from twisted.python.failure import Failure


class FakeContext:
    """Minimal ShellContext: fixed variables and a recording substitution."""

    def __init__(self, env: dict[str, str] | None = None) -> None:
        self.env = env or {}
        self.substitutions: list[str] = []
        self.charged: list[int] = []
        self.status = "0"

    def get_variable(self, name: str) -> str | None:
        return self.env.get(name)

    def get_status(self) -> str:
        return self.status

    def get_pid(self) -> str:
        return "4242"

    def charge_expansion(self, size: int) -> None:
        self.charged.append(size)

    def command_substitution(self, source: str) -> Deferred[str]:
        self.substitutions.append(source)
        # Echo back a marker so tests can assert the captured source text.
        return succeed(f"<{source.strip()}>")

    def expand_tilde(self, prefix: str) -> str | None:
        homes = {"": self.env.get("HOME", "/root"), "+": "/cwd", "root": "/root"}
        return homes.get(prefix)


def evaluate_now(parser: BashParser, statement: Command) -> list[str]:
    """Drive the evaluator coroutine; every await here resolves synchronously,
    so the result is available before this returns."""
    results: list[list[str]] = []
    ensureDeferred(parser.evaluate(statement)).addCallback(results.append)
    assert results, "evaluation suspended unexpectedly"
    return results[0]


class BashParseTokenTests(unittest.TestCase):
    """Tokenisation and quoting behaviour."""

    def setUp(self) -> None:
        self.ctx = FakeContext({"LOGNAME": "root", "x": "hi"})
        self.parser = BashParser(self.ctx)

    def _tokens(self, line: str) -> list[str]:
        statement = self.parser.parse(line)[0]
        assert isinstance(statement, Command)
        return evaluate_now(self.parser, statement)

    def test_simple_words(self) -> None:
        self.assertEqual(self._tokens("echo hello world"), ["echo", "hello", "world"])

    def test_collapses_whitespace(self) -> None:
        self.assertEqual(self._tokens("echo   a    b"), ["echo", "a", "b"])

    def test_double_quotes_stripped(self) -> None:
        self.assertEqual(self._tokens('echo "a b"'), ["echo", "a b"])

    def test_adjacent_quotes_concatenate(self) -> None:
        self.assertEqual(self._tokens('echo "ls""ls"'), ["echo", "lsls"])

    def test_single_quote_inside_double(self) -> None:
        self.assertEqual(self._tokens("echo \"'ls'\""), ["echo", "'ls'"])

    def test_double_quote_inside_single(self) -> None:
        self.assertEqual(self._tokens("echo '\"ls\"'"), ["echo", '"ls"'])

    def test_backslash_n_in_double_quotes_kept(self) -> None:
        # bash does not treat \n specially inside double quotes
        self.assertEqual(self._tokens('echo "\\n"'), ["echo", "\\n"])

    def test_pipe_splits_stages(self) -> None:
        statement = self.parser.parse("echo a | grep b")[0]
        assert isinstance(statement, Pipeline)
        self.assertEqual(
            [evaluate_now(self.parser, s) for s in statement.stages],  # type: ignore[arg-type]
            [["echo", "a"], ["grep", "b"]],
        )


class BashParseVariableTests(unittest.TestCase):
    """Variable expansion, including the single-quote correctness fix."""

    def setUp(self) -> None:
        self.ctx = FakeContext({"LOGNAME": "root", "x": "hi"})
        self.parser = BashParser(self.ctx)

    def _tokens(self, line: str) -> list[str]:
        statement = self.parser.parse(line)[0]
        assert isinstance(statement, Command)
        return evaluate_now(self.parser, statement)

    def test_bare_variable_expands(self) -> None:
        self.assertEqual(self._tokens("echo $LOGNAME"), ["echo", "root"])

    def test_tilde_prefix_at_word_start(self) -> None:
        self.assertEqual(
            self._tokens("echo ~ ~/x ~root/a ~+ ~nosuch a~ ~\"/x\" '~' \\~"),
            [
                "echo",
                "/root",
                "/root/x",
                "/root/a",
                "/cwd",
                "~nosuch",
                "a~",
                "~/x",
                "~",
                "~",
            ],
        )

    def test_tilde_prefix_ends_at_a_colon(self) -> None:
        self.assertEqual(
            self._tokens("echo ~: ~:/x ~root:x ~nosuch:x ~/a:~ a:~"),
            ["echo", "/root:", "/root:/x", "/root:x", "~nosuch:x", "/root/a:~", "a:~"],
        )

    def test_tilde_result_is_not_split(self) -> None:
        self.ctx.env["HOME"] = "/home/a b"
        self.assertEqual(self._tokens("echo ~/x"), ["echo", "/home/a b/x"])

    def test_tilde_in_assignment_value(self) -> None:
        # After the "=" and after each ":" of a NAME=value word, also as an
        # argument (bash outside POSIX mode); not after a second "=".
        self.assertEqual(
            self._tokens("x=~/a:~root:b~ echo a=~ x=a=~ --opt=~ b:~"),
            ["x=/root/a:/root:b~", "echo", "a=/root", "x=a=~", "--opt=~", "b:~"],
        )

    def test_braced_variable_expands(self) -> None:
        self.assertEqual(self._tokens("echo ${LOGNAME}"), ["echo", "root"])

    def test_embedded_variable_expands(self) -> None:
        self.assertEqual(self._tokens('echo "X:$x"'), ["echo", "X:hi"])
        self.assertEqual(self._tokens("echo a${x}b"), ["echo", "ahib"])

    def test_unquoted_variable_after_literal_expands(self) -> None:
        # A bare $VAR directly after literal text must still expand, e.g.
        # PATH=$PATH:/x or url=$x/p.
        self.assertEqual(self._tokens("echo got=$x"), ["echo", "got=hi"])
        self.assertEqual(self._tokens("echo $x/p"), ["echo", "hi/p"])

    def test_bare_unset_variable_drops_word(self) -> None:
        self.assertEqual(self._tokens("echo $nope end"), ["echo", "end"])

    def test_embedded_unset_variable_expands_empty(self) -> None:
        # An embedded unset reference expands to empty, like bash. Single-quoted
        # refs stay literal (handled by the grammar), so awk/sed field idioms
        # still survive without a verbatim compromise.
        self.assertEqual(self._tokens('echo "X:$nope"'), ["echo", "X:"])
        self.assertEqual(self._tokens("echo a$nope"), ["echo", "a"])
        self.assertEqual(self._tokens("echo a${nope}b"), ["echo", "ab"])

    def test_length_of_a_value(self) -> None:
        self.assertEqual(self._tokens("echo ${#LOGNAME}"), ["echo", "4"])
        self.assertEqual(self._tokens("echo ${#nope}"), ["echo", "0"])

    def test_prefix_removal_shortest_and_longest(self) -> None:
        self.ctx.env["p"] = "/proc/123/exe"
        self.assertEqual(self._tokens("echo ${p#*/}"), ["echo", "proc/123/exe"])
        self.assertEqual(self._tokens("echo ${p##*/}"), ["echo", "exe"])
        self.assertEqual(self._tokens("echo ${p##/proc/}"), ["echo", "123/exe"])
        self.assertEqual(self._tokens("echo ${p#nomatch}"), ["echo", "/proc/123/exe"])

    def test_suffix_removal_shortest_and_longest(self) -> None:
        self.ctx.env["p"] = "/proc/123/exe"
        self.assertEqual(self._tokens("echo ${p%/*}"), ["echo", "/proc/123"])
        self.assertEqual(self._tokens("echo a${p%%/*}b"), ["echo", "ab"])
        self.assertEqual(self._tokens("echo ${p%.so}"), ["echo", "/proc/123/exe"])

    def test_pattern_substitution(self) -> None:
        # Each match is the longest; without a replacement it is removed.
        self.ctx.env["p"] = "a:b::c"
        for line, expected in (
            ("echo ${p/:/-}", ["echo", "a-b::c"]),
            ("echo ${p//:/-}", ["echo", "a-b--c"]),
            ("echo ${p//:}", ["echo", "abc"]),
            ("echo ${p/#a/X} ${p/#b/X}", ["echo", "X:b::c", "a:b::c"]),
            ("echo ${p/%c/Y} ${p/%b/Y}", ["echo", "a:b::Y", "a:b::c"]),
            ("echo ${p/*:/>} ${p//[ab]/_}", ["echo", ">c", "_:_::c"]),
            ("echo x${nosuch//a/b}y", ["echo", "xy"]),
        ):
            self.assertEqual(self._tokens(line), expected, line)

    def test_pattern_substitution_as_bash_5_2(self) -> None:
        # The output of GNU bash 5.2.15 on Debian 12.
        self.ctx.env.update(
            {"x": "abc", "p": "/usr/bin:/bin", "e": "", "l": "aXbXc", "s": "a[b]c"}
        )
        self.ctx.env.update({"d": "a-b]c^d&e", "n": "a\nb", "h": "a#b%c"})
        for expansion, expected in {
            # "&" is the matched text.
            "${x/b/[&]}": "a[b]c",
            "${x//?/<&>}": "<a><b><c>",
            "${x/%c/-&-}": "ab-c-",
            "${l//X/&&}": "aXXbXXc",
            "${x//b*/&&}": "abcbc",
            # "*" takes as much as it can, and only an empty value has an
            # empty match.
            "${x//*/[&]}": "[abc]",
            "${e//*/x}": "x",
            "${e/a/x}": "",
            "${p//:*b/X}": "/usr/binXin",
            "${p/%:*/X}": "/usr/binX",
            "${p/#*:/X}": "X/bin",
            "${n/a*b/X}": "X",
            # An empty pattern matches at the anchor; after "//" there is none.
            "${x/#/[&]}": "[]abc",
            "${x/%/[&]}": "abc[]",
            "${x//#a/Z}": "abc",
            "${h//#/Z}": "aZb%c",
            # Bracket expressions, and a "[" that opens none.
            "${p//[!a-z]/_}": "_usr_bin__bin",
            "${l//[^a]/_}": "a____",
            "${l//[[:upper:]]/_}": "a_b_c",
            "${s//[[]/X}": "aXb]c",
            "${s/[b/X}": "aX]c",
            "${d//[]-]/.}": "a.b.c^d&e",
            "${d//[b^]/.}": "a-.]c.d&e",
            "${d//[&^]/.}": "a-b]c.d.e",
            "${x//[c-a]/_}": "abc",
            # A "/" that comes first belongs to the pattern.
            "${p////_}": "_usr_bin:_bin",
            "${x/b/a/b}": "aa/bc",
        }.items():
            with self.subTest(expansion=expansion):
                self.assertEqual(
                    self._tokens(f'echo "{expansion}"'), ["echo", expected]
                )

    def test_pattern_substitution_takes_linear_time(self) -> None:
        self.ctx.env["x"] = "a" * 100_000
        for expansion in ("${x//b/c}", "${x//a/c}", "${x/%b/c}"):
            with self.subTest(expansion=expansion):
                started = time.thread_time()
                self._tokens(f"echo {expansion}")
                self.assertLess(time.thread_time() - started, 1)

    @patch.object(MatchBudget, "seconds", 0.01)
    def test_glob_patterns_of_a_command_share_one_matching_time(self) -> None:
        value = self.ctx.env["x"] = "a" * 4000
        started = time.monotonic()
        tokens = self._tokens("echo" + " ${x//a*a*a*b/c}" * 20)
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(tokens, ["echo"] + [value] * 20)
        # The next command has a budget of its own.
        self.assertEqual(self._tokens("echo ${x//a*a/c}"), ["echo", "c"])

    def test_size_of_a_substitution_is_charged_before_it_is_built(self) -> None:
        self.ctx.env["x"] = "a" * 1000
        for expansion, size in (
            ("${x//a/bb}", 2000),
            ("${x//?/&&&}", 3000),
            ("${x/*/&&}", 2000),
            ("${x//a}", 0),
            ("${x//b/c}", 1000),
        ):
            with self.subTest(expansion=expansion):
                self.ctx.charged.clear()
                self._tokens(f"echo {expansion}")
                self.assertEqual(self.ctx.charged, [size])
        # 10 GB, were it built.
        self.ctx.env["x"] = "a" * 1_000_000
        statement = self.parser.parse("echo ${x//a/" + "&" * 10_000 + "}")[0]
        assert isinstance(statement, Command)
        failures: list[Failure] = []
        with patch.object(self.ctx, "charge_expansion", side_effect=OverflowError):
            ensureDeferred(self.parser.evaluate(statement)).addErrback(failures.append)
        self.assertIsNotNone(failures[0].check(OverflowError))

    def test_pattern_substitution_with_a_space_is_split(self) -> None:
        # A cleaner script walks the directories of PATH with "${PATH//:/ }".
        self.ctx.env["d"] = "/usr/local/bin:/bin"
        self.assertEqual(
            self._tokens("find ${d//:/ }"), ["find", "/usr/local/bin", "/bin"]
        )
        self.assertEqual(
            self._tokens('echo "${d//:/ }"'), ["echo", "/usr/local/bin /bin"]
        )

    def test_removal_operand_may_hold_a_space(self) -> None:
        # The operand is part of the "${...}", not a word boundary.
        self.ctx.env["m"] = "123 / rw 0 0"
        self.assertEqual(self._tokens("kill -9 ${m%% *}"), ["kill", "-9", "123"])

    def test_removal_inside_double_quotes(self) -> None:
        self.ctx.env["p"] = "/a/b c"
        self.assertEqual(self._tokens('echo "${p##*/}|${p%/*}"'), ["echo", "b c|/a"])

    def test_removal_result_is_split_when_unquoted(self) -> None:
        self.ctx.env["p"] = "/a/b c"
        self.assertEqual(self._tokens("echo ${p##*/}"), ["echo", "b", "c"])

    def test_default_value(self) -> None:
        self.ctx.env["empty"] = ""
        self.assertEqual(self._tokens("echo ${nope:-asus}"), ["echo", "asus"])
        self.assertEqual(self._tokens("echo ${x:-asus}"), ["echo", "hi"])
        self.assertEqual(self._tokens('echo "${empty:-asus}"'), ["echo", "asus"])
        # Without the colon only an unset parameter takes the default.
        self.assertEqual(self._tokens('echo "${empty-asus}"'), ["echo", ""])
        self.assertEqual(self._tokens('echo "${nope-asus}"'), ["echo", "asus"])

    def test_alternate_value(self) -> None:
        self.ctx.env["empty"] = ""
        self.assertEqual(self._tokens('echo "${x:+set}"'), ["echo", "set"])
        self.assertEqual(self._tokens('echo "${nope:+set}"'), ["echo", ""])
        self.assertEqual(self._tokens('echo "${empty:+set}"'), ["echo", ""])
        self.assertEqual(self._tokens('echo "${empty+set}"'), ["echo", "set"])

    def test_operators_not_emulated_stay_a_syntax_error(self) -> None:
        for line in ("echo ${x:=y}", "echo ${x:1:2}", 'echo ${x#"h"}', "echo ${x:-$y}"):
            with self.subTest(line=line):
                self.assertIsInstance(self.parser.parse(line)[0], SyntaxError_)

    def test_single_quotes_never_expand(self) -> None:
        # Correctness improvement over the shlex path, which loses quoting and
        # would expand a set variable inside single quotes.
        self.assertEqual(self._tokens("echo '$LOGNAME'"), ["echo", "$LOGNAME"])

    def test_single_quoted_field_reference_survives(self) -> None:
        self.assertEqual(self._tokens("awk '{print $1}'"), ["awk", "{print $1}"])

    def test_question_mark_status(self) -> None:
        self.assertEqual(self._tokens("echo $?"), ["echo", "0"])

    def test_dollar_dollar_is_shell_pid(self) -> None:
        self.assertEqual(
            self._tokens('echo $$ "${$}" a$$b'), ["echo", "4242", "4242", "a4242b"]
        )


class BashParseArithmeticTests(unittest.TestCase):
    """$((...)) is arithmetic, evaluated after the expansions inside it."""

    def setUp(self) -> None:
        self.ctx = FakeContext({"x": "4", "sum": "1+2"})
        self.parser = BashParser(self.ctx)

    def _tokens(self, line: str) -> list[str]:
        statement = self.parser.parse(line)[0]
        assert isinstance(statement, Command)
        return evaluate_now(self.parser, statement)

    def test_arithmetic_expands_to_its_value(self) -> None:
        self.assertEqual(self._tokens("echo $((952*665+17))"), ["echo", "633097"])

    def test_arithmetic_in_double_quotes(self) -> None:
        self.assertEqual(self._tokens('echo "[$((x * 2))]"'), ["echo", "[8]"])

    def test_dollar_names_expand_as_text(self) -> None:
        # $sum is replaced by its text before evaluation: 2*1+2, not 2*(1+2)
        self.assertEqual(
            self._tokens("echo $((2*$sum)) $((2*sum))"), ["echo", "4", "6"]
        )

    def test_nested_arithmetic_and_parentheses(self) -> None:
        self.assertEqual(
            self._tokens("echo $(( $((1+2)) * (3 + (4)) ))"), ["echo", "21"]
        )

    def test_subshells_in_command_substitution_stay_commands(self) -> None:
        self._tokens("echo $((echo a); (echo b))")
        self.assertEqual(self.ctx.substitutions, ["(echo a); (echo b)"])

    def test_arithmetic_error_is_raised(self) -> None:
        statement = self.parser.parse("echo $((1/0))")[0]
        assert isinstance(statement, Command)
        failures: list[Any] = []
        ensureDeferred(self.parser.evaluate(statement)).addErrback(failures.append)
        self.assertEqual(len(failures), 1)
        self.assertEqual(
            str(failures[0].value), '1/0: division by 0 (error token is "0")'
        )


class BashParseRedirectionTests(unittest.TestCase):
    """Redirection operators are emitted as discrete tokens for runCommand."""

    def setUp(self) -> None:
        self.parser = BashParser(FakeContext())

    def _tokens(self, line: str) -> list[str]:
        statement = self.parser.parse(line)[0]
        assert isinstance(statement, Command)
        return evaluate_now(self.parser, statement)

    def test_stdout_redirect(self) -> None:
        self.assertEqual(self._tokens("echo a > f"), ["echo", "a", ">", "f"])

    def test_inline_stderr_redirect(self) -> None:
        # A file descriptor attached to the operator is one token.
        self.assertEqual(self._tokens("cmd 2>/dev/null"), ["cmd", "2>", "/dev/null"])

    def test_spaced_fd_is_an_argument(self) -> None:
        # Whitespace before ">" makes the digit a plain argument, not an fd
        # (bash: "echo 2 > f" writes "2" to f via stdout). See issue #2917.
        self.assertEqual(self._tokens("echo 2 > f"), ["echo", "2", ">", "f"])

    def test_fd_dup(self) -> None:
        self.assertEqual(self._tokens("cmd 2>&1"), ["cmd", "2>&", "1"])

    def test_append(self) -> None:
        self.assertEqual(self._tokens("cmd >> log"), ["cmd", ">>", "log"])

    def test_redirect_both_stdout_stderr(self) -> None:
        self.assertEqual(self._tokens("cmd &>/dev/null"), ["cmd", "&>", "/dev/null"])
        self.assertEqual(self._tokens("cmd &>> log"), ["cmd", "&>>", "log"])

    def test_missing_redirect_target_is_syntax_error(self) -> None:
        # A redirect with no target is a bash syntax error (issue #2920).
        for line in ("echo test >", "echo test 2>", "cmd >>"):
            statement = self.parser.parse(line)[0]
            self.assertIsInstance(statement, SyntaxError_)
            self.assertEqual(statement.token, "newline")  # type: ignore[union-attr]

    def test_redirect_before_operator_is_syntax_error(self) -> None:
        statement = self.parser.parse("echo x > | cat")[0]
        self.assertIsInstance(statement, SyntaxError_)
        self.assertEqual(statement.token, "|")  # type: ignore[union-attr]


class BashParseStatementTests(unittest.TestCase):
    """Statement splitting, substitution and subshells."""

    def setUp(self) -> None:
        self.ctx = FakeContext({"x": "hi"})
        self.parser = BashParser(self.ctx)

    def _eval(self, statement: object) -> list[str]:
        assert isinstance(statement, Command)
        return evaluate_now(self.parser, statement)

    def test_semicolon_splits(self) -> None:
        statements = self.parser.parse("echo a; echo b")
        self.assertEqual(
            [self._eval(s) for s in statements],
            [["echo", "a"], ["echo", "b"]],
        )

    def test_and_or_split_like_semicolon(self) -> None:
        statements = self.parser.parse("a && b || c")
        self.assertEqual(
            [self._eval(s) for s in statements],
            [["a"], ["b"], ["c"]],
        )

    def test_command_substitution_captures_source(self) -> None:
        statements = self.parser.parse("echo $(echo inner)")
        # The stub output contains a space, so the unquoted substitution splits.
        self.assertEqual(self._eval(statements[0]), ["echo", "<echo", "inner>"])
        self.assertEqual(self.ctx.substitutions, ["echo inner"])

    def test_backtick_substitution(self) -> None:
        statements = self.parser.parse("echo `id`")
        self.assertEqual(self._eval(statements[0]), ["echo", "<id>"])

    def test_command_substitution_as_whole_statement(self) -> None:
        # A command substitution that is the entire statement, or an assignment
        # value, parses as one command word -- not a misparsed bare "$" next to
        # a "(...)" subshell (which used to be a syntax error).
        self.assertEqual(self._eval(self.parser.parse("$(id)")[0]), ["<id>"])
        self.assertEqual(self._eval(self.parser.parse("x=$(id)")[0]), ["x=<id>"])
        self.assertEqual(
            self._eval(self.parser.parse("var=$( (echo a; echo b) )")[0]),
            ["var=<(echo a; echo b)>"],
        )

    def test_nested_substitution_source(self) -> None:
        # The inner $(...) source is handed to the context verbatim; the nested
        # shell parses it recursively rather than the grammar flattening it.
        statements = self.parser.parse("echo $(echo $(echo deep))")
        self.assertEqual(
            self._eval(statements[0]), ["echo", "<echo", "$(echo", "deep)>"]
        )
        self.assertEqual(self.ctx.substitutions, ["echo $(echo deep)"])

    def test_pipeline_stages(self) -> None:
        statements = self.parser.parse("echo a | tr a b | cat")
        self.assertEqual(len(statements), 1)
        node = statements[0]
        assert isinstance(node, Pipeline)
        self.assertEqual([type(s) for s in node.stages], [Command] * 3)
        self.assertEqual(
            [self._eval(s) for s in node.stages],
            [["echo", "a"], ["tr", "a", "b"], ["cat"]],
        )
        self.assertEqual([s.op for s in node.stages], [None] * 3)  # type: ignore[union-attr]

    def test_pipeline_join_operator(self) -> None:
        statements = self.parser.parse("true && echo a | cat")
        self.assertIsInstance(statements[0], Command)
        assert isinstance(statements[1], Pipeline)
        self.assertEqual(statements[1].op, "&&")

    def test_pipeline_newline_after_pipe(self) -> None:
        # bash keeps reading the pipeline on the next line after a "|".
        node = self.parser.parse("echo a |\n  cat")[0]
        assert isinstance(node, Pipeline)
        self.assertEqual(len(node.stages), 2)

    def test_pipeline_with_group_stages(self) -> None:
        for line, kinds in (
            ("(echo a) | cat", [Subshell, Command]),
            ("echo a | (cat)", [Command, Subshell]),
            ("{ echo a; } | cat", [BraceGroup, Command]),
            ("while true; do break; done | cat", [WhileClause, Command]),
            ("(echo a) | (cat) | cat", [Subshell, Subshell, Command]),
        ):
            with self.subTest(line=line):
                node = self.parser.parse(line)[0]
                assert isinstance(node, Pipeline)
                self.assertEqual([type(s) for s in node.stages], kinds)

    def test_pipe_without_stage_is_syntax_error(self) -> None:
        for line, token in (("| cat", "|"), ("echo a | | cat", "|"), ("echo a |", "")):
            with self.subTest(line=line):
                node = self.parser.parse(line)[0]
                assert isinstance(node, SyntaxError_)
                self.assertEqual(node.token, token)

    def test_pipe_before_a_list_operator_is_syntax_error(self) -> None:
        # The token bash 5.3 names for each line.
        for line, token in (
            ("echo a | ; cat", ";"),
            ("echo a | && cat", "&&"),
            ("echo a | || cat", "||"),
            ("echo a | & cat", "&"),
            ("echo a | &", "&"),
        ):
            with self.subTest(line=line):
                node = self.parser.parse(line)[0]
                assert isinstance(node, SyntaxError_)
                self.assertEqual(node.token, token)

    def test_lone_dollar_in_double_quotes(self) -> None:
        # bash keeps a "$" that starts no expansion: echo "cost: 5$" prints it.
        for line, expected in (
            ('echo "$"', ["echo", "$"]),
            ('echo "a $ b"', ["echo", "a $ b"]),
            ('echo "cost: 5$"', ["echo", "cost: 5$"]),
        ):
            with self.subTest(line=line):
                statements = self.parser.parse(line)
                self.assertIsInstance(statements[0], Command)
                self.assertEqual(self._eval(statements[0]), expected)

    def test_subshell_alone(self) -> None:
        statements = self.parser.parse("(echo one; echo two)")
        self.assertEqual(len(statements), 1)
        self.assertIsInstance(statements[0], Subshell)
        inner = statements[0].statements  # type: ignore[union-attr]
        self.assertEqual(
            [self._eval(s) for s in inner],
            [["echo", "one"], ["echo", "two"]],
        )

    def test_subshell_after_semicolon(self) -> None:
        statements = self.parser.parse("echo first; (echo second)")
        self.assertIsInstance(statements[0], Command)
        self.assertIsInstance(statements[1], Subshell)

    def test_substitution_is_lazy(self) -> None:
        # Command substitutions run when a statement is evaluated, not at parse
        # time; evaluating in order hits them in source order.
        statements = self.parser.parse("echo $(a); echo $(b)")
        self.assertEqual(self.ctx.substitutions, [])
        for statement in statements:
            self._eval(statement)
        self.assertEqual(self.ctx.substitutions, ["a", "b"])

    def test_subshell_in_middle_is_syntax_error(self) -> None:
        statements = self.parser.parse("echo before (echo middle) after")
        self.assertIsInstance(statements[0], SyntaxError_)
        self.assertEqual(statements[0].token, "(echo")  # type: ignore[union-attr]

    def test_leading_andor_is_syntax_error(self) -> None:
        statements = self.parser.parse("&& echo a")
        self.assertIsInstance(statements[0], SyntaxError_)
        self.assertEqual(statements[0].token, "&&")  # type: ignore[union-attr]

    def test_commands_before_error_are_kept(self) -> None:
        # A syntax error stops parsing but earlier statements still run.
        statements = self.parser.parse("echo ok ; uname -a (bad) | tr a b")
        self.assertIsInstance(statements[0], Command)
        self.assertEqual(self._eval(statements[0]), ["echo", "ok"])
        self.assertIsInstance(statements[1], SyntaxError_)

    def test_empty_line(self) -> None:
        self.assertEqual(self.parser.parse(""), [])

    def test_only_whitespace(self) -> None:
        self.assertEqual(self.parser.parse("   \t  "), [])


class BashParseCommentTests(unittest.TestCase):
    """A "#" starts a comment only at a word boundary, like bash."""

    def test_hash_after_quoted_atom_is_literal(self) -> None:
        # bash: echo ''#x prints "#x": the "#" is not at a word start.
        ctx = FakeContext()
        parser = BashParser(ctx)
        statements = parser.parse("echo ''#x")
        self.assertIsInstance(statements[0], Command)
        self.assertEqual(evaluate_now(parser, statements[0]), ["echo", "#x"])  # type: ignore[arg-type]

    def setUp(self) -> None:
        self.parser = BashParser(FakeContext())

    def _tokens(self, line: str) -> list[str]:
        statement = self.parser.parse(line)[0]
        assert isinstance(statement, Command)
        return evaluate_now(self.parser, statement)

    def test_trailing_comment_dropped(self) -> None:
        self.assertEqual(self._tokens("echo foo #comment"), ["echo", "foo"])

    def test_hash_inside_word_kept(self) -> None:
        self.assertEqual(self._tokens("echo a#b"), ["echo", "a#b"])

    def test_whole_line_comment_yields_nothing(self) -> None:
        self.assertEqual(self.parser.parse("# just a comment"), [])

    def test_hash_in_quotes_not_a_comment(self) -> None:
        self.assertEqual(self._tokens('echo "a # b"'), ["echo", "a # b"])


class BashParseCompoundTests(unittest.TestCase):
    """Compound commands parse into their structured AST nodes."""

    def setUp(self) -> None:
        self.ctx = FakeContext({"x": "hi"})
        self.parser = BashParser(self.ctx)

    def _one(self, line: str) -> object:
        statements = self.parser.parse(line)
        self.assertEqual(len(statements), 1)
        return statements[0]

    def _eval(self, command: object) -> list[str]:
        assert isinstance(command, Command)
        return evaluate_now(self.parser, command)

    def test_for_clause(self) -> None:
        node = self._one("for i in a b c; do echo $i; done")
        assert isinstance(node, ForClause)
        self.assertEqual(node.var, "i")
        self.assertEqual(self._eval(node.items), ["a", "b", "c"])
        self.assertEqual(len(node.body), 1)

    def test_for_multiline(self) -> None:
        node = self._one("for i in a b\ndo\n echo $i\ndone")
        assert isinstance(node, ForClause)
        self.assertEqual(self._eval(node.items), ["a", "b"])

    def test_if_clause(self) -> None:
        node = self._one(
            "if true; then echo a; elif false; then echo b; else echo c; fi"
        )
        assert isinstance(node, IfClause)
        self.assertEqual(len(node.branches), 2)
        self.assertIsNotNone(node.else_body)

    def test_while_clause(self) -> None:
        node = self._one("while true; do echo x; done")
        assert isinstance(node, WhileClause)
        self.assertFalse(node.until)

    def test_until_clause(self) -> None:
        node = self._one("until false; do echo x; done")
        assert isinstance(node, WhileClause)
        self.assertTrue(node.until)

    def test_case_clause(self) -> None:
        node = self._one("case $x in a) echo 1;; b|c) echo 2;; *) echo 3;; esac")
        assert isinstance(node, CaseClause)
        self.assertEqual([pats for pats, _ in node.items], [["a"], ["b", "c"], ["*"]])

    def test_case_inside_subshell(self) -> None:
        node = self._one("(case a in a) echo one;; esac)")
        assert isinstance(node, Subshell)
        self.assertEqual(len(node.statements), 1)
        inner = node.statements[0]
        assert isinstance(inner, CaseClause)
        self.assertEqual([pats for pats, _ in inner.items], [["a"]])

    def test_case_inside_command_substitution(self) -> None:
        node = self._one("x=$(case a in a) echo one;; esac)")
        assert isinstance(node, Command)
        self._eval(node)
        self.assertEqual(self.ctx.substitutions, ["case a in a) echo one;; esac"])

    def test_case_multiline(self) -> None:
        node = self._one("case $x in\n  a)\n    echo 1\n    ;;\n  *) echo 2;;\nesac")
        assert isinstance(node, CaseClause)
        self.assertEqual([pats for pats, _ in node.items], [["a"], ["*"]])
        self.assertEqual(self._eval(node.items[0][1][0]), ["echo", "1"])

    def test_case_body_may_use_esac_as_word(self) -> None:
        node = self._one("case a in a) echo esac;; esac")
        assert isinstance(node, CaseClause)
        self.assertEqual(self._eval(node.items[0][1][0]), ["echo", "esac"])

    def test_case_last_item_without_terminator(self) -> None:
        node = self._one("case a in a) echo 1; esac")
        assert isinstance(node, CaseClause)
        self.assertEqual(self._eval(node.items[0][1][0]), ["echo", "1"])

    def test_case_item_with_empty_body(self) -> None:
        node = self._one("case a in a) ;; *) echo 2;; esac")
        assert isinstance(node, CaseClause)
        self.assertEqual(node.items[0], (["a"], []))

    def test_double_semicolon_outside_case_is_error(self) -> None:
        # bash: "syntax error near unexpected token `;;'"
        node = self._one("echo a ;; echo b")
        self.assertIsInstance(node, SyntaxError_)

    def test_brace_group(self) -> None:
        node = self._one("{ echo a; echo b; }")
        assert isinstance(node, BraceGroup)
        self.assertEqual(len(node.statements), 2)

    def test_function_paren_form(self) -> None:
        node = self._one("f() { echo hi; }")
        assert isinstance(node, FunctionDef)
        self.assertEqual(node.name, "f")

    def test_function_keyword_form(self) -> None:
        node = self._one("function g { echo g; }")
        assert isinstance(node, FunctionDef)
        self.assertEqual(node.name, "g")

    def test_function_paren_spacing_forms(self) -> None:
        for line in (
            "f () { echo hi; }",
            "f( ) { echo hi; }",
            "f ( ) { echo hi; }",
            "f(){ echo hi; }",
        ):
            with self.subTest(line=line):
                node = self._one(line)
                assert isinstance(node, FunctionDef)
                self.assertEqual(node.name, "f")

    def test_nested_subshell(self) -> None:
        node = self._one("( (echo a) )")
        assert isinstance(node, Subshell)
        self.assertEqual(len(node.statements), 1)
        self.assertIsInstance(node.statements[0], Subshell)

    def test_subshells_joined_by_andor(self) -> None:
        statements = self.parser.parse("(echo a) && (echo b) || (echo c)")
        self.assertEqual([type(s) for s in statements], [Subshell] * 3)
        self.assertEqual([s.op for s in statements], [None, "&&", "||"])  # type: ignore[union-attr]

    def test_adjacent_subshells_are_syntax_error(self) -> None:
        # bash: "syntax error near unexpected token `('"
        node = self._one("(echo a)(echo b)")
        self.assertIsInstance(node, SyntaxError_)

    def test_function_parens_after_argument_is_syntax_error(self) -> None:
        # bash: "syntax error near unexpected token `('"
        node = self._one("echo f()")
        assert isinstance(node, SyntaxError_)
        self.assertEqual(node.token, "(")

    def test_empty_subshell_alone_is_syntax_error(self) -> None:
        # bash: "syntax error near unexpected token `)'"
        node = self._one("()")
        self.assertIsInstance(node, SyntaxError_)

    def test_newline_separates_statements(self) -> None:
        statements = self.parser.parse("echo a\necho b\necho c")
        self.assertEqual(len(statements), 3)
        self.assertEqual(self._eval(statements[0]), ["echo", "a"])

    def test_reserved_word_as_argument(self) -> None:
        # "done" outside a loop is an ordinary argument, not a keyword.
        node = self._one("echo done")
        self.assertEqual(self._eval(node), ["echo", "done"])

    def test_compound_join_operator(self) -> None:
        statements = self.parser.parse("true && for i in 1; do echo $i; done")
        self.assertIsInstance(statements[0], Command)
        self.assertIsInstance(statements[1], ForClause)
        self.assertEqual(statements[1].op, "&&")  # type: ignore[union-attr]

    def test_unterminated_for_is_error(self) -> None:
        node = self._one("for i in 1 2 3; do echo $i")
        self.assertIsInstance(node, SyntaxError_)


class BashParseBashDeviationTests(unittest.TestCase):
    """Places where the parser disagrees with bash; each test asserts what
    bash does."""

    def setUp(self) -> None:
        self.parser = BashParser(FakeContext())

    def test_words_after_subshell_are_syntax_error(self) -> None:
        # bash: "syntax error near unexpected token `echo'"; the words after
        # the ")" are currently dropped without a word.
        statements = self.parser.parse("(echo a) echo b")
        self.assertIsInstance(statements[0], SyntaxError_)
        self.assertEqual(statements[0].token, "echo")  # type: ignore[union-attr]

    def test_stray_close_paren_is_syntax_error(self) -> None:
        # bash: "syntax error near unexpected token `)'"; the ")" is currently
        # ignored and the command runs.
        for line in ("echo )", "echo x86*)", ")"):
            with self.subTest(line=line):
                statements = self.parser.parse(line)
                self.assertEqual(len(statements), 1)
                self.assertIsInstance(statements[0], SyntaxError_)
                self.assertEqual(statements[0].token, ")")  # type: ignore[union-attr]

    def test_case_pattern_with_leading_paren(self) -> None:
        # bash allows the optional "(" before a case pattern: "(a) cmd;;".
        statements = self.parser.parse("case a in (a) echo one;; (b|c) echo two;; esac")
        self.assertEqual(len(statements), 1)
        node = statements[0]
        assert isinstance(node, CaseClause)
        self.assertEqual([pats for pats, _ in node.items], [["a"], ["b", "c"]])


class BashParseAmbiguityTests(unittest.TestCase):
    """Balanced parentheses must have exactly one parse.

    Earley builds every reading of the input before priorities pick one, so a
    grammar in which "(" or ")" can be read either as a group delimiter or as
    a bare token makes the parse cost grow superlinearly with the number of
    "(...)" / "$(...)" groups on a line (issue #40597)."""

    explicit: Lark

    @classmethod
    def setUpClass(cls) -> None:
        cls.explicit = Lark(
            _GRAMMAR,
            start="start",
            parser="earley",
            lexer="dynamic",
            ambiguity="explicit",
        )

    def _assert_unambiguous(self, line: str) -> None:
        tree = self.explicit.parse(line)
        ambiguous = sum(1 for t in tree.iter_subtrees() if t.data == "_ambig")
        self.assertEqual(ambiguous, 0, f"ambiguous parse for {line!r}")

    def test_subshells(self) -> None:
        self._assert_unambiguous("(echo a) ; (echo b) && (echo c)")

    def test_command_substitutions(self) -> None:
        self._assert_unambiguous('echo "$(uname -a) $(id)" ; x=$(hostname)')

    def test_function_definition(self) -> None:
        self._assert_unambiguous("f() { echo hi; }; f")

    def test_comment_and_redirections(self) -> None:
        self._assert_unambiguous("echo a > f 2>&1 && echo b || echo c & # done\n")

    def test_case_clause(self) -> None:
        self._assert_unambiguous(
            "case $x in a) echo 1;; (b|c) echo 2;; esac ; (echo d) ; case y in *) ;; esac"
        )

    def test_nested_case_without_final_dsemi(self) -> None:
        """esac closes a case only in command position, so a body ending
        without ;; cannot absorb the next esac as a command."""
        self._assert_unambiguous(
            "case a in N) ;; *) case a in N) ;; *) echo two; esac; esac"
        )

    def test_arithmetic(self) -> None:
        self._assert_unambiguous(
            'echo $((1+2)) "$(( (x) * $((y)) ))" $((echo a); (echo b)) $(id)'
        )

    def test_parameter_operators(self) -> None:
        self._assert_unambiguous(
            'echo ${x} ${#x} ${#} ${x#a} ${x##*/} "${x%% *}" ${1:-a b} ${x+y}#z'
        )

    def test_recon_shaped_line(self) -> None:
        stmt = "echo $(id) ; (ls /proc | head -n 1) ; x=$(cat /etc/hostname)"
        self._assert_unambiguous(" ; ".join([stmt] * 2))

    def test_heredoc_operators(self) -> None:
        # What the grammar sees once the pre-scanner has cut the bodies out.
        self._assert_unambiguous("cat <<EOF | tr a-z A-Z\n\n\n")
        self._assert_unambiguous("cat <<-EOF 2<<'B' <<<word <f 3<<\\X\n\n")

    def test_heredoc_body(self) -> None:
        tree = Lark(
            _GRAMMAR,
            start="heredoc_body",
            parser="earley",
            lexer="dynamic",
            ambiguity="explicit",
        ).parse("a $x ${y} $(id) `uname` \\$ \\\\ \\a $ \\\nb\n")
        ambiguous = sum(1 for t in tree.iter_subtrees() if t.data == "_ambig")
        self.assertEqual(ambiguous, 0)


class BashParseIncompleteTests(unittest.TestCase):
    """Input that ends too early is flagged, not rejected, so a line-fed
    shell can wait for the rest."""

    def setUp(self) -> None:
        self.parser = BashParser(FakeContext())

    def _marker(self, text: str) -> SyntaxError_:
        statements = self.parser.parse(text)
        marker = statements[-1]
        self.assertIsInstance(marker, SyntaxError_, statements)
        assert isinstance(marker, SyntaxError_)
        return marker

    def test_open_constructs_are_incomplete(self) -> None:
        for text in (
            "if true",
            "if true; then",
            "while true; do",
            "until false",
            "for i in 1 2",
            "for i",
            "case x",
            "case x in",
            "case x in a)",
            "case x in a) echo;;",
            "{ echo a",
            "( echo a",
            "f() {",
            "f()",
            "function f",
            "echo a |",
            "echo a &&",
            "echo a ||",
        ):
            with self.subTest(text=text):
                marker = self._marker(text)
                self.assertTrue(marker.incomplete)
                self.assertEqual((marker.token, marker.opener), ("", ""))
                self.assertEqual(marker.lineno, 2)

    def test_open_quotes_name_their_closer_and_line(self) -> None:
        for text, opener, lineno in (
            ('echo "a\nb', '"', 1),
            ("echo 'a\nb", "'", 1),
            ("echo `ls\n", "`", 1),
            ("echo ${x\n", "}", 1),
            ("echo $(ls", ")", 2),
            ("echo $(ls\n\n", ")", 3),
            ("echo a \\\n", "\\", 2),
        ):
            with self.subTest(text=text):
                marker = self._marker(text)
                self.assertTrue(marker.incomplete)
                self.assertEqual((marker.opener, marker.lineno), (opener, lineno))

    def test_real_errors_are_not_incomplete(self) -> None:
        for text, token in (
            ("echo >", "newline"),
            ("for", "newline"),
            ("function", "newline"),
            ("case", "newline"),
            ("f() echo", "echo"),
            ("fi", "fi"),
            ("echo )", ")"),
            ("case x in a) ;; esac extra)", ")"),
        ):
            with self.subTest(text=text):
                marker = self._marker(text)
                self.assertFalse(marker.incomplete)
                self.assertEqual(marker.token, token)
                self.assertEqual(marker.lineno, 1)

    def test_complete_input_has_no_marker(self) -> None:
        for text in (
            "echo if",
            "echo done",
            "echo a # 'b",
            "case x in esac",
            "echo a &&\necho b",
            "echo a |\ncat",
            "echo a \\\nb",
            "cat <<< word",
            "echo $((1+2))",
            # A "<<" inside $((...)) is a left shift, not a heredoc operator.
            "echo $((1<<3))",
            'echo "$((1<<3))"',
            "echo $(( (1<<3) + 1 ))",
            "echo $(( $((1<<2)) << 1 ))",
        ):
            with self.subTest(text=text):
                statements = self.parser.parse(text)
                self.assertFalse(
                    statements
                    and isinstance(statements[-1], SyntaxError_)
                    and statements[-1].incomplete,
                    statements,
                )

    def test_first_line_offsets_line_numbers(self) -> None:
        for text, lineno in (("if true", 6), ("echo >", 5)):
            marker = self.parser.parse(text, first_line=5)[-1]
            assert isinstance(marker, SyntaxError_)
            self.assertEqual(marker.lineno, lineno)
        command = self.parser.parse("echo a\necho b", first_line=5)[1]
        assert isinstance(command, Command)
        self.assertEqual(command.lineno, 6)


class RedirectionOperatorLexingTests(unittest.TestCase):
    def setUp(self) -> None:
        self.parser = BashParser(FakeContext())

    def _operators(self, text: str) -> list[str]:
        command = self.parser.parse(text)[0]
        assert isinstance(command, Command)
        return [item for item in command.items if isinstance(item, str)]

    def test_each_operator_is_one_token(self) -> None:
        self.assertEqual(self._operators("cat <f"), ["<"])
        self.assertEqual(self._operators("cat <<<w"), ["<<<"])
        self.assertEqual(self._operators("cat 2<f 3<<<w >>o"), ["2<", "3<<<", ">>"])
        self.assertEqual(self._operators("cat 2>&1 <f"), ["2>&", "<"])


class BashParseNegationTests(unittest.TestCase):
    """``! pipeline``: the reserved word ``!`` at the start of a statement."""

    def setUp(self) -> None:
        self.parser = BashParser(FakeContext())

    def test_negated_simple_command(self) -> None:
        statements = self.parser.parse("! false")
        self.assertEqual(len(statements), 1)
        node = statements[0]
        assert isinstance(node, Negation)
        self.assertIsNone(node.op)
        assert isinstance(node.statement, Command)
        self.assertIsNone(node.statement.op)
        self.assertEqual(evaluate_now(self.parser, node.statement), ["false"])

    def test_negation_covers_the_whole_pipeline(self) -> None:
        node = self.parser.parse("! echo a | grep -q b")[0]
        assert isinstance(node, Negation)
        assert isinstance(node.statement, Pipeline)
        self.assertEqual(len(node.statement.stages), 2)

    def test_negation_carries_the_join_operator(self) -> None:
        statements = self.parser.parse("true && ! false || echo x")
        self.assertEqual(len(statements), 3)
        node = statements[1]
        assert isinstance(node, Negation)
        self.assertEqual(node.op, "&&")
        assert isinstance(node.statement, Command)
        self.assertIsNone(node.statement.op)

    def test_negated_compound_command(self) -> None:
        node = self.parser.parse("! { false; }")[0]
        assert isinstance(node, Negation)
        self.assertIsInstance(node.statement, BraceGroup)
        node = self.parser.parse("if ! false; then :; fi")[0]
        assert isinstance(node, IfClause)
        self.assertIsInstance(node.branches[0][0][0], Negation)

    def test_double_negation_nests(self) -> None:
        node = self.parser.parse("! ! false")[0]
        assert isinstance(node, Negation)
        assert isinstance(node.statement, Negation)
        self.assertIsInstance(node.statement.statement, Command)

    def test_bare_bang_negates_an_empty_command(self) -> None:
        for line in ("!", "!; echo x", "!\necho x"):
            with self.subTest(line=line):
                node = self.parser.parse(line)[0]
                assert isinstance(node, Negation)
                self.assertIsNone(node.statement)

    def test_bang_is_only_reserved_as_a_word_of_its_own(self) -> None:
        for line in ("!false", "'!' false", "\\! false", "echo !"):
            with self.subTest(line=line):
                self.assertIsInstance(self.parser.parse(line)[0], Command)

    def test_operator_or_closer_after_bang_is_a_syntax_error(self) -> None:
        for line, token in (
            ("! && true", "&&"),
            ("! || true", "||"),
            ("! | true", "|"),
            ("! fi", "fi"),
        ):
            with self.subTest(line=line):
                statements = self.parser.parse(line)
                error = statements[-1]
                assert isinstance(error, SyntaxError_)
                self.assertEqual(error.token, token)

    def test_incomplete_compound_after_bang_reads_on(self) -> None:
        statements = self.parser.parse("! if true")
        error = statements[-1]
        assert isinstance(error, SyntaxError_)
        self.assertTrue(error.incomplete)


if __name__ == "__main__":
    unittest.main()
