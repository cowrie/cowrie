# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: End-to-end tests for shell flow control (for/if/while/until/case,
# ABOUTME: brace groups, functions, break/continue) driven through the protocol.

from __future__ import annotations

import itertools
import os
import tempfile
import unittest
from unittest.mock import patch

from twisted.logger import capturedLogs, formatEvent

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.shell.server import CpuAllowance
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class FlowControlTests(unittest.TestCase):
    """for / if / while / until / case / functions, run through the shell."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, line: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line.encode())
        value = bytes(self.tr.value())
        if value.endswith(PROMPT):
            value = value[: -len(PROMPT)]
        return value

    # -- for ----------------------------------------------------------------

    def test_for_literal_list(self) -> None:
        self.assertEqual(self._run("for i in 1 2 3; do echo $i; done"), b"1\n2\n3\n")

    def test_for_over_variable_value(self) -> None:
        self.assertEqual(
            self._run("for w in a b c; do echo got $w; done"),
            b"got a\ngot b\ngot c\n",
        )

    def test_for_multiline(self) -> None:
        script = "for i in x y\ndo\n  echo $i\ndone"
        self.assertEqual(self._run(script), b"x\ny\n")

    def test_nested_for(self) -> None:
        self.assertEqual(
            self._run("for i in 1 2; do for j in a b; do echo $i$j; done; done"),
            b"1a\n1b\n2a\n2b\n",
        )

    # -- if -----------------------------------------------------------------

    def test_if_true_branch(self) -> None:
        self.assertEqual(
            self._run("if [ -f /etc/passwd ]; then echo yes; else echo no; fi"),
            b"yes\n",
        )

    def test_if_else_branch(self) -> None:
        self.assertEqual(
            self._run("if [ -f /no/such ]; then echo yes; else echo no; fi"),
            b"no\n",
        )

    def test_if_elif(self) -> None:
        self.assertEqual(
            self._run("if false; then echo a; elif true; then echo b; else echo c; fi"),
            b"b\n",
        )

    def test_if_uses_command_status(self) -> None:
        self.assertEqual(self._run("if true; then echo ran; fi"), b"ran\n")

    def test_and_chained_conditions(self) -> None:
        self.assertEqual(
            self._run("if [ -d /etc ] && [ -f /etc/passwd ]; then echo both; fi"),
            b"both\n",
        )

    # -- while / until ------------------------------------------------------

    def test_while_breaks_out(self) -> None:
        self.assertEqual(
            self._run("while true; do echo once; break; done"),
            b"once\n",
        )

    def test_until_runs_until_true(self) -> None:
        self.assertEqual(
            self._run("until [ -f /etc/passwd ]; do echo loop; done"),
            b"",
        )

    def test_while_infinite_is_capped(self) -> None:
        # A runaway loop must terminate at the safety cap rather than hang.
        from cowrie.shell.honeypot import MAX_WHILE_ITERATIONS

        output = self._run("while true; do echo x; done")
        self.assertEqual(output.count(b"x\n"), MAX_WHILE_ITERATIONS)

    def test_while_false_condition_exit_status(self) -> None:
        # A while whose body never runs exits 0, not the failing condition's
        # status. The condition must not leak into $?.
        self.assertEqual(self._run("while false; do echo x; done; echo $?"), b"0\n")

    def test_until_true_condition_exit_status(self) -> None:
        self.assertEqual(self._run("until true; do echo x; done; echo $?"), b"0\n")

    # -- break / continue ---------------------------------------------------

    def test_break_stops_loop(self) -> None:
        self.assertEqual(
            self._run(
                "for i in 1 2 3 4 5; do echo $i; if [ $i -eq 3 ]; then break; fi; done"
            ),
            b"1\n2\n3\n",
        )

    def test_continue_skips_iteration(self) -> None:
        self.assertEqual(
            self._run(
                "for i in 1 2 3 4; do if [ $i -eq 2 ]; then continue; fi; echo $i; done"
            ),
            b"1\n3\n4\n",
        )

    def test_break_only_inner_loop(self) -> None:
        self.assertEqual(
            self._run(
                "for i in 1 2; do for j in a b c; do "
                "if [ $j = b ]; then break; fi; echo $i$j; done; done"
            ),
            b"1a\n2a\n",
        )

    # bash 5.3 reports a break / continue with no loop in the running function
    # or shell, then carries on with status 0.
    NO_LOOP = "break: only meaningful in a `for', `while', or `until' loop\n"

    def test_break_outside_a_loop_is_reported(self) -> None:
        self.assertEqual(
            self._run("break; echo rc=$?"),
            f"-bash: {self.NO_LOOP}rc=0\n".encode(),
        )

    def test_break_in_a_function_does_not_end_the_callers_loop(self) -> None:
        err = f"-bash: {self.NO_LOOP}"
        self.assertEqual(
            self._run(
                "f() { break; echo inf; }; "
                "for i in 1 2; do echo $i; f; echo after; done"
            ),
            f"1\n{err}inf\nafter\n2\n{err}inf\nafter\n".encode(),
        )

    def test_continue_in_a_function_does_not_skip_the_callers_body(self) -> None:
        err = "-bash: " + self.NO_LOOP.replace("break", "continue")
        self.assertEqual(
            self._run("f() { continue; }; for i in 1 2; do f; echo $i; done"),
            f"{err}1\n{err}2\n".encode(),
        )

    def test_loop_inside_a_function_still_breaks(self) -> None:
        self.assertEqual(
            self._run(
                "f() { for j in a b; do break; done; echo inner; }; "
                "for i in 1; do f; echo $i; done"
            ),
            b"inner\n1\n",
        )

    def test_break_in_a_subshell_does_not_end_the_loop(self) -> None:
        err = f"-bash: {self.NO_LOOP}"
        self.assertEqual(
            self._run("for i in 1 2; do (break; echo sub); echo $i; done"),
            f"{err}sub\n1\n{err}sub\n2\n".encode(),
        )

    def test_break_in_a_child_shell_does_not_end_the_loop(self) -> None:
        err = f"bash: line 1: {self.NO_LOOP}"
        self.assertEqual(
            self._run("for i in 1 2; do bash -c 'break; echo child'; echo $i; done"),
            f"{err}child\n1\n{err}child\n2\n".encode(),
        )

    # -- case ---------------------------------------------------------------

    def test_case_glob_match(self) -> None:
        self.assertEqual(
            self._run("case abc in a*) echo starts-a;; *) echo other;; esac"),
            b"starts-a\n",
        )

    def test_case_default(self) -> None:
        self.assertEqual(
            self._run("case xyz in a*) echo a;; *) echo default;; esac"),
            b"default\n",
        )

    def test_case_alternation(self) -> None:
        self.assertEqual(
            self._run("case b in a) echo A;; b|c) echo BC;; esac"),
            b"BC\n",
        )

    def test_case_fallthrough_runs_next_body_untested(self) -> None:
        # ";&" runs the next item's body without testing its patterns.
        self.assertEqual(
            self._run("case a in a) echo A;& b) echo B;; c) echo C;; esac"),
            b"A\nB\n",
        )

    def test_case_continue_tests_later_patterns(self) -> None:
        # ";;&" goes on testing the patterns of the items after it.
        self.assertEqual(
            self._run(
                "case a in a) echo A;;& b) echo B;;& *) echo star;; c) echo C;; esac"
            ),
            b"A\nstar\n",
        )

    def test_case_fallthrough_from_last_item(self) -> None:
        self.assertEqual(self._run("case a in a) echo A;& esac"), b"A\n")

    def test_case_matched_empty_body_status(self) -> None:
        # A matched but empty case body resets $? to 0; the prior command's
        # status must not leak through.
        self.assertEqual(self._run("false; case x in x) ;; esac; echo $?"), b"0\n")

    def test_case_quoted_part_before_glob(self) -> None:
        # The quoted part is literal, the rest of the pattern is a glob.
        line = "case '{}' in 'status':*) echo m;; *) echo n;; esac"
        self.assertEqual(self._run(line.format("status:0")), b"m\n")
        self.assertEqual(self._run(line.format("xstatus:0")), b"n\n")

    def test_case_glob_before_quoted_part(self) -> None:
        line = "case '{}' in *'status:0') echo m;; *) echo n;; esac"
        self.assertEqual(self._run(line.format("top_status:0")), b"m\n")
        self.assertEqual(self._run(line.format("top_status:1")), b"n\n")

    def test_case_quoted_part_between_globs(self) -> None:
        line = "case '{}' in *\"/proc/\"*|*'(deleted)'*) echo m;; *) echo n;; esac"
        self.assertEqual(self._run(line.format("tmpfs /proc/fs tmpfs")), b"m\n")
        self.assertEqual(self._run(line.format("/bin/x (deleted)")), b"m\n")
        self.assertEqual(self._run(line.format("proc /proc proc")), b"n\n")

    def test_case_quoted_metacharacters_are_literal(self) -> None:
        for pattern in ("'a*'b", '"a*"b', "a\\*b"):
            line = "case '{}' in " + pattern + ") echo m;; *) echo n;; esac"
            self.assertEqual(self._run(line.format("a*b")), b"m\n", pattern)
            self.assertEqual(self._run(line.format("axb")), b"n\n", pattern)
        line = "case '{}' in 'x[1]') echo m;; *) echo n;; esac"
        self.assertEqual(self._run(line.format("x[1]")), b"m\n")
        self.assertEqual(self._run(line.format("x1")), b"n\n")

    def test_case_adjacent_quoted_parts(self) -> None:
        self.assertEqual(
            self._run("case abcd in a'b'*\"d\") echo m;; *) echo n;; esac"), b"m\n"
        )
        self.assertEqual(
            self._run('case \'a"b\' in "a\\"b") echo m;; *) echo n;; esac'), b"m\n"
        )

    # -- brace group --------------------------------------------------------

    def test_brace_group(self) -> None:
        self.assertEqual(self._run("{ echo a; echo b; }"), b"a\nb\n")

    # -- functions ----------------------------------------------------------

    def test_function_definition_and_call(self) -> None:
        self.assertEqual(
            self._run("greet() { echo hello $1; }; greet world"),
            b"hello world\n",
        )

    def test_function_arg_count(self) -> None:
        self.assertEqual(
            self._run("count() { echo $#; }; count a b c"),
            b"3\n",
        )

    def test_function_sees_only_its_own_arguments(self) -> None:
        """A call with fewer arguments than the caller has leaves the higher
        ones unset in the body, and the caller gets its own back after
        (checked against bash 5.3)."""
        self.assertEqual(
            self._run(
                'f() { echo "[$1][$2][$3] $#"; }; '
                'g() { f a; echo "[$1][$2][$3] $#"; }; g x y z'
            ),
            b"[a][][] 1\n[x][y][z] 3\n",
        )

    def test_function_without_arguments_hides_the_callers(self) -> None:
        self.assertEqual(
            self._run('f() { echo "[$1] $# [$@]"; }; g() { f; echo "[$1] $#"; }; g x'),
            b"[] 0 []\n[x] 1\n",
        )

    def test_function_keyword_form(self) -> None:
        self.assertEqual(
            self._run("function f { echo from_f; }; f"),
            b"from_f\n",
        )

    def test_function_forwards_all_arguments(self) -> None:
        self.assertEqual(
            self._run("f() { echo before $@ after; }; f one two"),
            b"before one two after\n",
        )

    def test_function_with_no_arguments_expands_at_to_nothing(self) -> None:
        """$@ with no positional parameters contributes no words at all, so
        the extra separator a phantom empty argument produces must not
        appear."""
        self.assertEqual(
            self._run("f() { echo before $@ after; }; f"),
            b"before after\n",
        )

    def test_function_with_no_arguments_expands_star_to_nothing(self) -> None:
        self.assertEqual(
            self._run("f() { echo before $* after; }; f"),
            b"before after\n",
        )

    # A function that reports how many arguments it got and each one.
    SHOW_ARGS = 'g() { echo n=$#; for a in "$@"; do echo "<$a>"; done; };'

    def test_quoted_at_keeps_each_argument_a_separate_word(self) -> None:
        self.assertEqual(
            self._run(self.SHOW_ARGS + 'f() { g "$@"; }; f a "b c" ""'),
            b"n=3\n<a>\n<b c>\n<>\n",
        )

    def test_quoted_at_with_no_arguments_is_no_word(self) -> None:
        self.assertEqual(self._run(self.SHOW_ARGS + 'f() { g "$@"; }; f'), b"n=0\n")

    def test_quoted_at_joins_prefix_and_suffix_to_outer_arguments(self) -> None:
        self.assertEqual(
            self._run(self.SHOW_ARGS + 'f() { g "x$@y"; }; f a "b c"'),
            b"n=2\n<xa>\n<b cy>\n",
        )

    def test_quoted_at_with_no_arguments_keeps_surrounding_text(self) -> None:
        self.assertEqual(
            self._run(self.SHOW_ARGS + 'f() { g "x$@y"; }; f'), b"n=1\n<xy>\n"
        )

    def test_quoted_at_next_to_empty_quotes_is_one_empty_word(self) -> None:
        self.assertEqual(
            self._run(self.SHOW_ARGS + 'f() { g "$@"""; }; f'), b"n=1\n<>\n"
        )

    def test_quoted_at_twice_in_one_word_joins_last_to_first(self) -> None:
        self.assertEqual(
            self._run(self.SHOW_ARGS + 'f() { g "$@$@"; }; f a b'),
            b"n=3\n<a>\n<ba>\n<b>\n",
        )

    def test_quoted_at_in_assignment_joins_with_spaces(self) -> None:
        self.assertEqual(
            self._run(self.SHOW_ARGS + 'f() { x="$@"; g "$x"; }; f a "b c"'),
            b"n=1\n<a b c>\n",
        )

    def test_quoted_star_stays_one_word(self) -> None:
        self.assertEqual(
            self._run(self.SHOW_ARGS + 'f() { g "$*"; }; f a "b c"'),
            b"n=1\n<a b c>\n",
        )

    def test_braced_quoted_at_keeps_each_argument_a_separate_word(self) -> None:
        self.assertEqual(
            self._run(self.SHOW_ARGS + 'f() { g "${@}"; }; f a "b c"'),
            b"n=2\n<a>\n<b c>\n",
        )

    def test_braced_special_parameters_expand(self) -> None:
        self.assertEqual(
            self._run('f() { echo ${#} "${*}" ${1}; }; f a b'), b"2 a b a\n"
        )

    def test_braced_status_expands(self) -> None:
        self.assertEqual(self._run("false; echo ${?}"), b"1\n")

    def test_top_level_has_no_positional_parameters(self) -> None:
        """An interactive shell has no positional parameters: $@ and $* are
        empty and $# is 0, never the literal text."""
        self.assertEqual(self._run('echo "[$@]" "[$*]" "[$#]"'), b"[] [] [0]\n")

    def test_top_level_unquoted_at_expands_to_nothing(self) -> None:
        self.assertEqual(self._run("echo before $@ after"), b"before after\n")

    # -- exit status propagation -------------------------------------------

    def test_status_after_if(self) -> None:
        self.assertEqual(self._run("if true; then true; fi; echo $?"), b"0\n")

    def test_status_after_for(self) -> None:
        self.assertEqual(self._run("for i in 1; do false; done; echo $?"), b"1\n")

    # -- realistic downloader idiom ----------------------------------------

    def test_download_retry_idiom(self) -> None:
        # The canonical "try each mirror until one works" loop. echo stands in
        # for a downloader; the first success breaks the loop.
        self.assertEqual(
            self._run(
                "for url in http://a/x http://b/x; do echo fetch $url && break; done"
            ),
            b"fetch http://a/x\n",
        )

    # -- parameter operators inside loops ------------------------------------

    def test_loop_over_paths_takes_the_last_component(self) -> None:
        self.assertEqual(
            self._run("for p in /proc/1 /proc/22; do echo ${p##*/}; done"),
            b"1\n22\n",
        )

    def test_read_loop_cuts_each_line(self) -> None:
        self.assertEqual(
            self._run(
                "while read -r line; do echo ${line%%:*}; done < /etc/passwd"
                " | head -n 2"
            ),
            b"root\ndaemon\n",
        )

    def test_process_killer_loops_are_not_a_syntax_error(self) -> None:
        # Sent by a telnet bot before it looks for a writable directory: the
        # two loops end processes whose binary was deleted or that are mounted
        # over. Nothing matches here, so they print nothing.
        for line in (
            "for pid in /proc/1; do case $(ls -l $pid/exe) in "
            "*'(deleted)'*|*'/.'*) kill -9 ${pid##*/} ;; esac; done",
            'while read -r line; do case $line in *"/proc/"*) '
            "pid=${line##*/proc/}; kill -9 ${pid%% *}; ;; esac; done < /proc/mounts",
        ):
            with self.subTest(line=line):
                self.assertEqual(self._run(line), b"")

    def test_script_default_for_a_missing_argument(self) -> None:
        self.assertEqual(
            self._run('f() { TAG="${1:-asus}"; echo $TAG; }; f; f zte'),
            b"asus\nzte\n",
        )


if __name__ == "__main__":
    unittest.main()


class WorkLimitTests(unittest.TestCase):
    """Commands that finish at once run in one reactor turn, so the work one
    line may start is bounded: a recursive function or loops nested in loops
    must give the prompt back instead of holding every session."""

    def setUp(self) -> None:
        # The clock stands still, so only the limit a test is about can end
        # its line, however slow the machine is.
        clock = patch("time.thread_time", lambda: 0.0)
        clock.start()
        self.addCleanup(clock.stop)
        # The CPU allowance of the connection would end a line on a slow
        # interpreter first; it is not what these tests are about.
        allowance = patch.object(CpuAllowance, "limit", 0.0)
        allowance.start()
        self.addCleanup(allowance.stop)
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def _run(self, line: str) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line.encode())
        value = bytes(self.tr.value())
        self.assertTrue(value.endswith(PROMPT), value[-200:])
        return value[: -len(PROMPT)]

    def test_recursive_function_stops_at_the_nesting_limit(self) -> None:
        """As bash with FUNCNEST: the error, and the rest of the line is
        discarded."""
        self.assertEqual(
            self._run("f() { f; }; f; echo after"),
            b"-bash: f: maximum function nesting level exceeded (1000)\n",
        )

    def test_caller_state_is_restored_after_the_nesting_limit(self) -> None:
        self._run("set -- a b")
        self._run("f() { f x y z; }; f")
        self.assertEqual(self._run("echo $1 $#"), b"a 2\n")

    def test_nested_loops_stop_at_the_command_limit(self) -> None:
        self.assertEqual(
            self._run(
                "while :; do while :; do while :; do :; done; done; done; echo after"
            ),
            b"",
        )

    def test_next_line_runs_after_a_stopped_line(self) -> None:
        self._run("while :; do while :; do while :; do :; done; done; done")
        self.assertEqual(self._run("echo next"), b"next\n")

    def test_line_stops_when_it_runs_too_long(self) -> None:
        """Expensive commands reach the time limit before the count. The
        fake clock moves ten seconds per reading: past the limit at once."""
        clock = itertools.count(0.0, 10.0)
        with patch("time.thread_time", lambda: next(clock)):
            self.assertEqual(self._run("echo 1; echo 2"), b"")
        self.assertEqual(self._run("echo next"), b"next\n")

    def _stop_log(self, line: str) -> list[str]:
        with capturedLogs() as events:
            self._run(line)
        return [
            formatEvent(event)
            for event in events
            if "Line stopped" in event.get("log_format", "")
        ]

    def test_command_limit_stop_is_logged_as_such(self) -> None:
        self.assertEqual(
            self._stop_log("while :; do while :; do :; done; done"),
            ["Line stopped after 100000 commands: command limit reached"],
        )

    def test_time_limit_stop_is_logged_as_such(self) -> None:
        clock = itertools.count(0.0, 10.0)
        with patch("time.thread_time", lambda: next(clock)):
            self.assertEqual(
                self._stop_log("echo 1; echo 2"),
                ["Line stopped after 0 commands: CPU time limit reached"],
            )

    def test_time_other_processes_use_does_not_count(self) -> None:
        """Only the CPU time this thread uses counts. On a busy host the
        wall clock runs on while other processes have the CPU; that time
        must not end a line."""
        clock = itertools.count(0.0, 10.0)
        with patch("time.monotonic", lambda: next(clock)):
            self.assertEqual(self._run("echo 1; echo 2"), b"1\n2\n")

    def test_long_loop_within_the_limit_runs_in_full(self) -> None:
        digits = "0 1 2 3 4 5 6 7 8 9"
        line = (
            f"n=0; for a in {digits}; do for b in {digits}; do "
            f"for c in {digits}; do for d in {digits}; do n=$((n+1)); "
            "done; done; done; done; echo $n"
        )
        self.assertEqual(self._run(line), b"10000\n")
