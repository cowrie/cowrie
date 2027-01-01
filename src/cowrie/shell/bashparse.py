# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Lark-based bash-subset parser that turns a command line into a list
# ABOUTME: of statements (token lists, subshells, syntax errors) for the shell.

"""
A small Lark grammar and evaluator that tokenises a command line and resolves
its quoting, redirection, command substitution and subshells for the shell in
``honeypot.py``.

The parser produces a list of :class:`Statement` objects -- simple commands and
the compound commands ``for`` / ``if`` / ``while`` / ``until`` / ``case``, brace
groups, subshells and function definitions -- each carrying the operator that
joins it to the previous one (``;`` / ``&&`` / ``||``) and still-unevaluated word
trees. Words are expanded only when a statement is about to run (see
:meth:`BashParser.evaluate`), so the shell can interleave parsing and execution
like a real shell. The control operators a real shell cares about — ``|`` and
the redirection operators — pass through as their own string tokens so the
existing ``CommandParser`` / ``runCommand`` machinery consumes the result
unchanged.

There is a single tokeniser for the whole language: the Lark grammar lexes a
line (or a whole multi-line script) into word trees and control tokens, and the
recursive descent in :meth:`BashParser._parse_list` recognises reserved words
only at a command position to build the compound structure, exactly as a real
shell parses. The one clause the grammar recognises itself is ``case``: its
pattern close is the only ``)`` bash allows without a matching ``(``, so the
grammar can keep every other paren paired.
Newlines separate statements like ``;`` so a script is parsed directly rather
than line-by-line.

The grammar models the subset of bash that Cowrie emulates: lists separated by
``;`` / newline / ``&&`` / ``||``, pipelines (optionally negated with ``!``),
simple redirections, single/double
quoting, ``$VAR`` / ``${VAR}`` expansion, command substitution (``$(...)`` and
backticks), subshells (``(...)``), the compound commands above, and function
definitions.

Known deviations from standard bash (none are emulated yet):

* A list ended by ``&`` runs in a subshell like a background job, but to its
  end before the next command starts; there is no job table (``jobs``,
  ``fg``, ``wait`` for a job) and no "Done" notice.
* Brace (``{a,b}`` / ``{1..3}``) and ANSI-C quoting (``$'...'``) are passed
  through literally. Tilde expansion is done (see :meth:`BashParser._tildes`),
  except for the directory stack forms ``~+N`` / ``~-N``.
* Of the parameter expansion operators, the length (``${#x}``), the prefix
  and suffix removals (``${x#p}``, ``${x##p}``, ``${x%p}``, ``${x%%p}``) and
  the default and alternate values (``${x:-w}``, ``${x-w}``, ``${x:+w}``,
  ``${x+w}``) and the pattern substitutions (``${x/a/b}``, ``${x//a/b}``,
  ``${x/#a/b}``, ``${x/%a/b}``) are emulated, each with a literal operand: one
  holding a quote, a backslash or another expansion is a syntax error, as are
  the remaining operators (``${x:=w}``, ``${x:?w}``, ``${x:1:2}`` ...).
* Arithmetic expansion (``$((...))``, see ``arithmetic``) has no assignment,
  increment or comma operators, and nests parentheses at most three deep.
  A rejected expression fails only its own statement, where bash also
  discards the rest of the line.
* Word splitting always uses the default ``IFS`` (space, tab, newline); an
  assigned ``IFS`` is ignored.
* Pathname expansion (globbing of ``*`` / ``?`` / ``[...]``) is left to the
  individual command implementations, not done by the parser; ``case`` patterns
  are matched with fnmatch.
* A compound command nested inside ``$(...)`` is not captured (its output is
  empty); command substitution captures simple commands and subshells only.
* ``$@`` / ``$#`` / ``$*`` expand to the positional parameters of the running
  function or script; with none set they are empty (``$#`` is 0). ``$?`` is
  the last exit status and ``$$`` the shell's process ID; ``$!`` is kept
  literally.

Here-documents are lifted out of the input before the grammar sees it, by the
pre-scanner in ``prescan`` (the body of ``<<EOF`` depends on an earlier word,
which a context-free grammar cannot express): each rides on its command as a
:class:`HereDoc` item and is expanded with the command's words.

Incomplete input -- an open quote, ``$(``, ``${`` or backtick, a trailing
backslash, a compound command still missing its closing word, a line ending
in ``|`` / ``&&`` / ``||``, or a here-document body without its delimiter --
comes back in the result's ``incomplete`` (an :class:`Incomplete`). A shell
reading line by line keeps the text and asks for more (the ``> `` prompt);
one given the whole text at once reports it the way bash does at end of
file. Any other input the grammar cannot parse surfaces as a
plain syntax error.
"""

from __future__ import annotations

import bisect
import contextlib
import fnmatch
import re
from dataclasses import dataclass, field
from operator import itemgetter
from typing import TYPE_CHECKING, Protocol, Self

if TYPE_CHECKING:
    from collections.abc import Awaitable, Iterator

from lark import Lark, Token, Tree
from lark.exceptions import LarkError, UnexpectedCharacters, UnexpectedToken
from lark.lark import PostLex
from twisted.logger import Logger

from cowrie.core.config import CowrieConfig
from cowrie.shell import arithmetic, matching
from cowrie.shell.parser import Field, HereDocBody
from cowrie.shell.prescan import ARITH_BODY, HereDoc, ScanResult, scan

# Grammar for the supported bash subset. Whitespace is significant as a word
# separator, so it is matched explicitly rather than ignored: adjacent atoms
# with no whitespace between them form a single word ("a"$x'b' -> one word).
#
# The grammar is a single tokeniser for the whole language: it emits a flat
# stream of word trees, "(...)" and case groups, and control tokens
# (separators, pipes, redirections, newlines). The structure above a simple
# command -- &&/|| lists, pipelines, and the compound commands
# for/if/while/until, brace groups and function definitions -- is recognised
# by the recursive descent in :meth:`BashParser._parse_list`, which reads
# reserved words only at a command position, exactly as a real shell does.
# Keeping one tokeniser means the script-level constructs reuse the same
# quoting, expansion and redirection lexing as a single interactive line.
#
# The grammar is LALR(1), parsed with Lark's contextual lexer: each token is
# lexed with only the terminals the parser can accept at that point, and the
# parse is linear in the input size. Lark settles a shift/reduce conflict by
# shifting and only logs it, so test_bashparse asserts the grammar has no
# conflict but the one it documents.


_GRAMMAR = r"""
// A line is contents (words, groups, comments) and operators in any order.
// Whitespace is REQUIRED between two contents, so a run of atoms with no
// spaces is a single word (a"b"$c -> one word) while operators stay
// self-delimiting (echo a|b is three tokens); it is optional around an
// operator. Two left-recursive sequences -- _after_content and _after_op,
// named for what they end in -- give every whitespace run exactly one place
// to attach.
start: _WS? _seq?
_seq: (_after_content | _after_op) _WS?
_after_content: _content | _after_content _WS _arg | _after_op _WS? _content
// After another word, "esac" is an ordinary argument ("echo esac"). In command
// position it only ever closes a case (LITERAL never matches it), so a case
// body without a final ";;" cannot absorb the next "esac" as a command. This
// is the grammar's one shift/reduce conflict: after "a) echo x ", an "esac"
// could close the case or be an argument; the shift reads it as an argument,
// as bash does.
_arg: _content | esac_arg
esac_arg: ESAC -> word
_after_op: _op | _after_content _WS? _op | _after_op _WS? _op
_content: subshell | word | _funcdef | case_clause | _COMMENT
// A function definition's "()" is one token, so "f()", "f ()" and "f ( )"
// all read the same way, and the body may follow it directly ("f(){ ...; }").
// The token takes the spaces before it, so the parser need not decide what a
// space after a word leads to; its priority makes it win over those spaces.
_funcdef: word FUNC_PARENS _content?
FUNC_PARENS.2: /[ \t]*\([ \t]*\)/
_op: SEP | PIPE | AMP | IO_REDIR | REDIR | NEWLINE

// "(" only ever opens a group and ")" only ever closes one: a "(...)" is a
// subshell, a "(" that never closes is a syntax error, and the one ")" bash
// allows without a matching "(" -- the close of a case pattern like "x86*)"
// -- is recognised by the case_clause rule below. A subshell has at least one command:
// "( )" is a syntax error in bash, and an empty "()" is FUNC_PARENS.
subshell: LPAR body RPAR
body: _WS? _seq

// "case WORD in [(]PAT[|PAT]...) BODY ;; ... esac". The keywords are only
// keywords here: elsewhere "case", "in" and "esac" lex as ordinary words.
// Every item but the last ends with ";;", as in bash. The word may be "esac"
// ("case esac in ..."); as the first pattern, "esac" closes the case.
case_clause: CASE _WS (word | esac_arg) _WS IN _blank* case_item* last_case_item? ESAC
case_item: _case_head DSEMI _blank*
last_case_item: _case_head -> case_item
_case_head: (LPAR _WS?)? case_patterns RPAR start
case_patterns: word (_WS? PIPE _WS? word)* _WS?
_blank: _WS | NEWLINE
// The lexer reads "case" as CASE wherever a word may start, ahead of LITERAL;
// _ReservedWords turns it back into a word outside command position, which
// takes more context than the lexer has. A "case" with no whitespace after
// it stays a word, so a bare "case" is an error like a bare "for".
CASE.2: /case(?=[ \t])/
IN: /in(?!\S)/
ESAC: /esac(?![^\s;&|<>()])/

// A "#" starts a comment only at a word start (see _COMMENT), so a LITERAL
// never begins with one; inside a word ("a#b", "''#x") it is ordinary text.
word: _atom (_atom | HASH_LITERAL)*
_atom: sq | dq | arith | cmdsub | backtick | dollar_brace | param_op | dollar_var | ESC | BARE_DOLLAR | LITERAL
HASH_LITERAL: /#[^ \t\r\n|&;<>()$`'"\\]*/

// An explicit "$(" terminal: BARE_DOLLAR never matches before a "(". A
// "$((" that a "))" closes is arithmetic, so "$(" never starts one; any other
// "$((", such as "$((echo a); (echo b))", is a substitution of a subshell.
cmdsub: CMDSUB_OPEN start ")"
CMDSUB_OPEN: /\$\((?!\(@ARITH_BODY@\)\))/
arith: ARITH
ARITH: /\$\(\(@ARITH_BODY@\)\)/

backtick: "`" _bq_atom* "`"
_bq_atom: bq_dollar_var | bq_dollar_brace | bq_param_op | BQ_LITERAL
BQ_LITERAL: /[^`]+/

dq: "\"" _dq_part* "\""
_dq_part: dq_arith | dq_cmdsub | dq_backtick | dq_dollar_brace | dq_param_op | dq_dollar_var | DQ_ESC | DQ_TEXT | BARE_DOLLAR
DQ_TEXT: /[^"$`\\]+/
// A lone backslash is literal only where it escapes nothing, so "\\" has
// exactly one reading: one escaped backslash, never two literal ones. The
// backslash comes last in each class: Lark reads \\" as an escaped quote and
// would drop it from the class.
DQ_ESC: /\\[$`"\\]/ | /\\(?![$`"\\])/

sq: SQ
SQ: /'[^']*'/

dollar_brace: "${" BRACE_NAME "}"
BRACE_NAME: /[_a-zA-Z0-9]+|[?@$#!*]/

// A parameter expansion with an operator: the length "${#x}", or a name, an
// operator and a literal operand ("${x##*/}", "${x%% *}", "${1:-default}",
// "${PATH//:/ }").
// One token, so the operand may hold spaces and "#"; it ends at the first
// "}". An operator always follows the name, which a dollar_brace never has,
// so a "${...}" has one reading.
param_op: PARAM_OP
PARAM_OP: /\$\{(?:#[_a-zA-Z0-9]+|[_a-zA-Z0-9]+(?:##?|%%?|:?[-+]|\/\/?)[^}$`'"\\]*)\}/

dollar_var: DOLLAR_NAME | DOLLAR_SPECIAL
DOLLAR_NAME: /\$[_a-zA-Z0-9]+/
DOLLAR_SPECIAL: /\$[?@$#!*]/

ESC: /\\./

// A single-character operator never matches where a longer one starts
// (";;", ";&", "&&", "||", "&>"), so each operator has exactly one reading.
// DSEMI is any of the three case item terminators: ";;", ";&" and ";;&".
DSEMI: /;;&?|;&/
SEP: "&&" | "||" | /;(?![;&])/
PIPE: /\|(?!\|)/
AMP: /&(?![&>])/
// A redirection with a file descriptor directly attached to it ("2>", "2>&",
// "1>>"): one token, so the digit is a file descriptor, not an argument (a
// LITERAL never matches digits directly before "<" or ">"). A digit separated
// by whitespace ("2 >") stays an ordinary word, which is how bash tells the
// two apart. The here-document operators "<<" and "<<-" and the here-string
// "<<<" are tokens of their own, longest first, and "<" / "<<" never match
// where a longer one starts, so each has exactly one reading. The body of a
// here-document is not in the input the grammar sees: the pre-scanner lifted
// it out (see prescan.py), leaving the operator and its delimiter word.
IO_REDIR: /\d+(?:>>|>&|>|<<<|<<-|<<(?![<-])|<(?!<))/
REDIR: />>|>&|&>>|&>|>(?![>&])|<<<|<<-|<<(?![<-])|<(?!<)/

LPAR: "("
RPAR: ")"
// A newline separates statements like ";" (so a multi-line script is parsed
// directly); a backslash-newline is a line continuation and counts as
// whitespace (see _WS below).
NEWLINE: /\r?\n/

// A "$" that does not start an expansion: never where DOLLAR_NAME,
// DOLLAR_SPECIAL, "${" or "$(" would match, so a "$x" has one reading.
BARE_DOLLAR: /\$(?![_a-zA-Z0-9{(?@$#!*])/
// Not a "#" first (that is a comment), and not digits directly before a
// redirection operator (that is an IO_REDIR file descriptor, "2>&1").
LITERAL: /(?!#|\d+[<>]|esac(?=[ \t\r\n|&;<>()]|$))[^ \t\r\n|&;<>()$`'"\\]+/

// A "#" at a word start begins a comment.
_COMMENT: /#[^\r\n]*/

// Inline whitespace and line continuations only; a bare newline is NEWLINE.
_WS: /([ \t]|\\\r?\n)+/

// Second start rule: the body of a here-document with an unquoted delimiter.
// It reads like the inside of double quotes -- parameter and command
// substitution, no quoting -- except that a backslash escapes only $ ` \
// and a newline (a line continuation); before anything else it is literal.
heredoc_body: _hd_part*
_hd_part: hd_arith | hd_cmdsub | hd_backtick | hd_dollar_brace | hd_param_op | hd_dollar_var | HD_ESC | HD_TEXT | BARE_DOLLAR
HD_TEXT: /[^$`\\]+/
HD_ESC: /\\[$`\\]/ | /\\\r?\n/ | /\\(?![$`\\\r\n])/

// The expansions once more for each quoting context, under the same tree
// names. The parser reaches a shared rule in one state whatever the context,
// and the lexer would then accept what may follow the expansion in any of
// them (after "$i" in "do echo $i; done", "; done" would lex as text in
// double quotes). A rule per context keeps the states, and the lexer, apart.
dq_arith: ARITH -> arith
dq_cmdsub: CMDSUB_OPEN start ")" -> cmdsub
dq_backtick: "`" _bq_atom* "`" -> backtick
dq_dollar_brace: "${" BRACE_NAME "}" -> dollar_brace
dq_param_op: PARAM_OP -> param_op
dq_dollar_var: DOLLAR_NAME -> dollar_var
    | DOLLAR_SPECIAL -> dollar_var
hd_arith: ARITH -> arith
hd_cmdsub: CMDSUB_OPEN start ")" -> cmdsub
hd_backtick: "`" _bq_atom* "`" -> backtick
hd_dollar_brace: "${" BRACE_NAME "}" -> dollar_brace
hd_param_op: PARAM_OP -> param_op
hd_dollar_var: DOLLAR_NAME -> dollar_var
    | DOLLAR_SPECIAL -> dollar_var
bq_dollar_brace: "${" BRACE_NAME "}" -> dollar_brace
bq_param_op: PARAM_OP -> param_op
bq_dollar_var: DOLLAR_NAME -> dollar_var
    | DOLLAR_SPECIAL -> dollar_var
""".replace("@ARITH_BODY@", ARITH_BODY)

# Tokens after which the next word is in command position.
_COMMAND_START = frozenset(
    {
        "SEP",
        "PIPE",
        "AMP",
        "NEWLINE",
        "DSEMI",
        "LPAR",
        "RPAR",
        "CMDSUB_OPEN",
        "FUNC_PARENS",
    }
)
# Reserved words a command may follow directly ("do case ...").
_LEADING_RESERVED = frozenset(
    {"!", "{", "do", "elif", "else", "if", "then", "until", "while"}
)


class _ReservedWords(PostLex):
    """Keeps "case" the CASE keyword only where bash reads a reserved word:
    at the start of the input, after an operator, or after a reserved word
    that a command follows. Anywhere else the lexer's CASE becomes an
    ordinary word ("echo case x")."""

    always_accept = ()

    def process(self, stream: Iterator[Token]) -> Iterator[Token]:
        command_position = True
        for token in stream:
            if token.type == "_WS":
                yield token
                continue
            if token.type == "CASE" and not command_position:
                token = Token.new_borrow_pos("LITERAL", token.value, token)
            elif token.type == "LITERAL" and command_position:
                command_position = token.value in _LEADING_RESERVED
            else:
                command_position = token.type in _COMMAND_START
            yield token


_parser = Lark(
    _GRAMMAR,
    start=["start", "heredoc_body"],
    parser="lalr",
    lexer="contextual",
    postlex=_ReservedWords(),
    propagate_positions=True,
)


def max_input_size() -> int:
    """Maximum size of shell input fed to the parser in one call
    ([shell] max_input_size). The parse cost grows in step with input size,
    so unbounded attacker-controlled input (e.g. a multi-megabyte file
    downloaded in place of a payload and run with ``sh x``) could block the
    reactor for minutes and use a lot of memory."""
    return CowrieConfig.getint("shell", "max_input_size", fallback=16384)


def max_heredoc_size() -> int:
    """Maximum characters kept of one here-document body ([shell]
    max_heredoc_size). A body is attacker data that never reaches the
    parser unexpanded (an unquoted body larger than max_input_size is used
    literally), so this is a memory cap only: lines beyond it are dropped
    while the delimiter is still awaited, and the input is still logged."""
    return CowrieConfig.getint("shell", "max_heredoc_size", fallback=1048576)


def exceeds_input_limit(text: str) -> bool:
    """Whether ``text`` is too large to be handed to the parser.

    The limit is ``max_input_size``, but it bounds what the grammar sees,
    not what the attacker sent: the pre-scanner lifts here-document
    bodies out before the grammar runs, so a large base64 payload fed to
    ``base64 -d << EOF`` is fine while the same number of characters of
    commands is not. The scan stops once the text left for the grammar
    passes the limit, so refusing a large file costs little.
    :meth:`BashParser.parse` applies the same limit to what it parses.
    """
    limit = max_input_size()
    if len(text) <= limit:
        return False
    return scan(text, max_heredoc=max_heredoc_size(), max_kept=limit).too_long


class ShellContext(Protocol):
    """What the evaluator needs from the live shell to evaluate words."""

    def get_variable(self, name: str) -> str | None:
        """Return the value of a shell variable, or None if unset."""
        ...

    def get_status(self) -> str:
        """Return ``$?`` -- the last command's exit status, as a string."""
        ...

    def get_pid(self) -> str:
        """Return ``$$`` -- the shell's process ID, as a string."""
        ...

    def command_substitution(self, source: str) -> Awaitable[str]:
        """Execute ``source``; the awaitable completes with its captured stdout
        (trailing newlines stripped) once every command in it has finished."""
        ...

    def expand_tilde(self, prefix: str) -> str | None:
        """The directory a tilde-prefix names: ``""`` for ``~`` (the home
        directory), ``"+"`` and ``"-"`` for the current and previous working
        directory, or a login name. None leaves the word as written."""
        ...

    def charge_expansion(self, size: int) -> None:
        """Count ``size`` characters an expansion produced. The shell may
        raise to stop the evaluation when it has produced too much."""
        ...


@dataclass
class Command:
    """A simple command, structure only.

    ``items`` keeps the ordered word trees (still unevaluated) interleaved with
    the redirection operator strings (``>``, ``2>`` ...) and any here-document
    (a :class:`HereDoc`, standing for its ``<<WORD`` operator and delimiter).
    Words are expanded against the live shell by :meth:`BashParser.evaluate`
    only when the command is about to run, so a same-line ``x=hi; echo $x``
    sees the assignment. ``op`` is the operator that joins this statement to
    the previous one (``None`` / ``;`` / ``&&`` / ``||``); ``line`` is the
    source the word trees point into, and ``lineno`` the 1-based line of that
    source it starts on.
    """

    items: list[str | Tree[Token] | HereDoc] = field(default_factory=list)
    line: str = ""
    op: str | None = None
    lineno: int = 0


@dataclass
class Pipeline:
    """``cmd | cmd ...``: two or more stages, each any kind of command (a simple
    command, a ``(...)`` or ``{ ...; }`` group, a loop ...), as in a real
    shell. ``op`` joins the pipeline to the previous statement; the stages
    themselves carry no join operator.
    """

    stages: list[Statement] = field(default_factory=list)
    op: str | None = None


@dataclass
class Negation:
    """``! pipeline``: run ``statement`` and invert its exit status, as bash
    does for a pipeline preceded by the reserved word ``!`` (0 becomes 1, any
    other status becomes 0). ``statement`` is a simple command, a compound
    command, a pipeline or another negation (``! ! cmd``); it is None for a
    bare ``!`` with nothing after it, whose status is 1. ``op`` joins the
    negation to the previous statement; the negated statement carries none.
    """

    statement: Statement | None = None
    op: str | None = None


@dataclass
class Subshell:
    """A ``(...)`` group, holding its parsed (still unevaluated) inner statements.

    The shell runs these statements in a child shell, so a ``cd``, an
    assignment or an ``exit`` inside the group does not reach the caller.
    ``op`` joins this group to the previous statement.
    """

    statements: list[Statement] = field(default_factory=list)
    op: str | None = None
    redirections: Command | None = None
    # The list a "&" ended ("a && b &"): bash runs it in a subshell as a job.
    background: bool = False


@dataclass
class BraceGroup:
    """A ``{ ...; }`` command group: its statements run in the current shell."""

    statements: list[Statement] = field(default_factory=list)
    op: str | None = None
    redirections: Command | None = None


@dataclass
class ForClause:
    """``for VAR in WORDS; do BODY; done``.

    ``items`` is a :class:`Command` whose words are the (unevaluated) ``in``
    list, expanded against the live shell when the loop runs.
    """

    var: str = ""
    items: Command | None = None
    body: list[Statement] = field(default_factory=list)
    op: str | None = None
    redirections: Command | None = None


@dataclass
class IfClause:
    """``if COND; then BODY; [elif COND; then BODY;]* [else BODY;] fi``.

    ``branches`` pairs each condition statement-list with its body; ``else_body``
    is the optional trailing ``else`` arm.
    """

    branches: list[tuple[list[Statement], list[Statement]]] = field(
        default_factory=list
    )
    else_body: list[Statement] | None = None
    op: str | None = None
    redirections: Command | None = None


@dataclass
class WhileClause:
    """``while COND; do BODY; done`` (or ``until`` when ``until`` is True)."""

    condition: list[Statement] = field(default_factory=list)
    body: list[Statement] = field(default_factory=list)
    until: bool = False
    op: str | None = None
    redirections: Command | None = None


@dataclass
class CaseClause:
    """``case WORD in PATTERN[|PATTERN]) BODY ;; ... esac``.

    ``word`` is a :class:`Command` carrying the (unevaluated) word to match;
    ``items`` pairs each list of raw glob patterns with its body.
    ``terminators`` holds each item's terminator: ";;" (stop), ";&" (run the
    next body as well) or ";;&" (go on testing the next patterns). An item
    written without one, the last, counts as ";;".
    """

    word: Command | None = None
    items: list[tuple[list[str], list[Statement]]] = field(default_factory=list)
    terminators: list[str] = field(default_factory=list)
    op: str | None = None
    redirections: Command | None = None


@dataclass
class FunctionDef:
    """``name() { BODY; }`` -- registers ``name`` for later invocation."""

    name: str = ""
    body: list[Statement] = field(default_factory=list)
    op: str | None = None


@dataclass
class SyntaxError_:
    """A bash-style syntax error to report verbatim.

    TODO: the trailing underscore avoids shadowing the builtin SyntaxError.
    Consider renaming to ParseError for clarity (touches honeypot.py and the
    tests).
    """

    token: str
    # The 1-based line of the parsed input the error is on, and that line's
    # text, which a non-interactive bash quotes after the message.
    lineno: int = 0
    source: str = ""
    # For input that ended inside a quote, backtick, ``$(`` or ``${``: the
    # closing character bash names in "unexpected EOF while looking for
    # matching `X'".
    opener: str = ""


@dataclass
class _OpenEnd(SyntaxError_):
    """Inside the parser: the input ended before a construct did. It stops
    the descent the way a syntax error does; :meth:`BashParser.parse` lifts
    it out of the statements into :attr:`ParseResult.incomplete`. ``opener``
    is as in :class:`Incomplete`."""


@dataclass
class Incomplete:
    """Input that ended before a construct did: a shell fed line by line
    reads on, one given the whole text reports an unexpected end of file.

    ``lineno`` is the line bash reports it on. ``opener`` names what is still
    open: the closing quote, backtick, ``)`` or ``}`` bash reports in
    "unexpected EOF while looking for matching `X'", ``\\`` for a trailing
    backslash, ``heredoc`` for a body without its delimiter, or empty for a
    compound command or operator still waiting for more words ("unexpected
    end of file"). ``heredocs`` lists the bodies still awaiting their
    delimiter, also inside an open ``$(`` or ``(``: a shell fed line by line
    stores the next lines for them, and bash warns about them when the input
    ends.
    """

    lineno: int
    opener: str = ""
    heredocs: list[HereDoc] = field(default_factory=list)
    line_continued: bool = False


@dataclass
class ParseResult:
    """What :meth:`BashParser.parse` found: the statements, in order, and
    whether the input ended inside a construct. The statements are those
    bash would run before it reaches that end."""

    statements: list[Statement]
    incomplete: Incomplete | None = None


class SourceText(str):
    """The stripped input the parser's trees point into, when the pre-scanner
    cut here-document bodies out of it. A plain str otherwise: this subclass
    remembers the original text and the cuts, so a span of a substitution or
    subshell can be sliced from the original with its bodies intact (see
    :meth:`BashParser._slice`)."""

    original: str
    cuts: list[tuple[int, int]]

    def __new__(cls, stripped: str, original: str, cuts: list[tuple[int, int]]) -> Self:
        text = super().__new__(cls, stripped)
        text.original = original
        text.cuts = cuts
        return text

    def to_original(self, pos: int) -> int:
        """The position in the original text of ``pos`` in the stripped one."""
        return pos + sum(removed for at, removed in self.cuts if at <= pos)


Statement = (
    Command
    | Pipeline
    | Negation
    | Subshell
    | BraceGroup
    | ForClause
    | IfClause
    | WhileClause
    | CaseClause
    | FunctionDef
    | SyntaxError_
)

# The compound commands a redirection can follow ("(...) > f", "done 2>&1"),
# carrying it in their ``redirections`` field.
REDIRECTABLE = (Subshell, BraceGroup, ForClause, IfClause, WhileClause, CaseClause)

# Reserved words recognised only at a command position (the start of a
# statement). Anywhere else they are ordinary arguments, so ``echo done`` still
# prints "done", exactly as in bash.
_RESERVED = frozenset(
    {
        "for",
        "in",
        "do",
        "done",
        "if",
        "then",
        "elif",
        "else",
        "fi",
        "while",
        "until",
        "case",
        "esac",
        "function",
        "{",
        "}",
    }
)

# Reserved words that only ever close a construct: at the start of a statement
# that is not the one closing the construct being parsed, each is a syntax
# error, never a command name.
_CLOSERS = frozenset({"then", "elif", "else", "fi", "do", "done", "esac", "}"})

# Tokens that end a statement, and those that end one pipeline stage.
_STATEMENT_END = frozenset({"SEP", "NEWLINE", "AMP"})
_STAGE_END = _STATEMENT_END | {"PIPE"}

_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
# A word whose leading literal is NAME= is an assignment.
_ASSIGNMENT_PREFIX = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
# Builtins whose NAME=value arguments are assignments, so not split.
_DECLARATION_BUILTINS = frozenset({"declare", "export", "local", "readonly", "typeset"})
# The characters an unquoted expansion splits on: bash's default IFS.
_IFS_WHITESPACE = " \t\n"
# The special parameters a ``$x`` / ``${x}`` reference can name.
_SPECIAL_PARAMS = frozenset("?@$#!*")

_UNQUOTED_EXPANSIONS = frozenset(
    {"dollar_var", "dollar_brace", "param_op", "cmdsub", "backtick"}
)
# A PARAM_OP token apart from its "${" and "}": the name, the operator and
# the operand (the length form "${#x}" is handled before this is used).
_PARAM_OP = re.compile(r"(\w+)(##?|%%?|:?[-+]|//?)(.*)", re.DOTALL | re.ASCII)


# The parts of a glob pattern that are not literal text: "*", "?" and a
# bracket expression, which may hold classes such as "[:digit:]".
_GLOB_PART = re.compile(
    r"\*+|\?|\[(?P<negated>[!^]?)(?P<set>(?:\[:[a-z]+:\]|.)(?:\[:[a-z]+:\]|[^\]])*)\]",
    re.DOTALL,
)
_WILDCARD = re.compile(r"\*+|\?")
# The characters of a bracket expression that mean something else in a regular
# expression's. The "[" of a class such as "[:digit:]" means the same in both.
_SET_SPECIAL = re.compile(r"[\\^&~|]|\[(?!:[a-z]+:\])")


def _glob_regex(pattern: str) -> str:
    """A glob pattern as a regular expression that matches the same text. A
    greedy ``*`` makes each match the longest there is, as bash wants it."""
    out: list[str] = []
    literal = 0
    # A "[" with no "]" after it is literal. Looking for its "]" from every
    # such "[" would take time quadratic in the length of the pattern.
    closed = pattern.rfind("]") + 1
    for part in (
        *_GLOB_PART.finditer(pattern, 0, closed),
        *_WILDCARD.finditer(pattern, closed),
    ):
        out.append(re.escape(pattern[literal : part.start()]))
        literal = part.end()
        if part[0][0] == "*":
            out.append(".*")
        elif part[0] == "?":
            out.append(".")
        else:
            negated = "^" if part["negated"] else ""
            members = _SET_SPECIAL.sub(r"\\\g<0>", part["set"])
            # A "]" that comes first is a member of the set.
            if members.startswith("]"):
                members = "\\" + members
            out.append(f"[{negated}{members}]")
    out.append(re.escape(pattern[literal:]))
    return "".join(out)


def _split_literal(value: str, every: bool, anchor: str, pattern: str) -> list[str]:
    """``value`` cut where the text ``pattern`` is, as ``${x/a/b}`` replaces
    it (see :meth:`BashParser._substitute`)."""
    if anchor == "#":
        return ["", value[len(pattern) :]] if value.startswith(pattern) else [value]
    if anchor == "%":
        if not value.endswith(pattern):
            return [value]
        return [value[: len(value) - len(pattern)], ""]
    return value.split(pattern, -1 if every else 1)


class _Cursor:
    """A forward cursor over the grammar's flat child stream."""

    def __init__(self, tokens: list[Tree[Token] | Token]) -> None:
        self.tokens = tokens
        self.pos = 0

    def peek(self, ahead: int = 0) -> Tree[Token] | Token | None:
        index = self.pos + ahead
        return self.tokens[index] if 0 <= index < len(self.tokens) else None

    def next(self) -> Tree[Token] | Token:
        token = self.tokens[self.pos]
        self.pos += 1
        return token


class BashParser:
    """Parse a command line into a list of statements for the shell to run."""

    _log = Logger()

    def __init__(self, context: ShellContext) -> None:
        self.context = context
        # Per-parse state: the number to add to every 1-based line of the
        # text being parsed (its first line in the shell's input), and the
        # here-documents the pre-scanner lifted out of it, by the position
        # of their "<<" in the stripped text.
        self._line_offset = 0
        self._line_gaps: list[tuple[int, int]] = []
        self._heredocs: dict[int, HereDoc] = {}
        # What the pattern substitutions of the command being expanded may
        # spend on matching.
        self._matching = matching.MatchBudget()

    # -- public API ---------------------------------------------------------

    def parse(self, text: str, *, first_line: int = 1) -> ParseResult:
        """
        Parse ``text`` into ordered statements. Raises nothing for input the
        grammar rejects: a :class:`SyntaxError_` ends the statements, with an
        empty token when the caller is to emit the generic message. Input
        that merely ends too early sets the result's ``incomplete`` (see the
        module docstring). ``first_line``
        is the line number of the text's first line, so a shell fed line by
        line can number its errors from the start of its input.

        Text longer than ``max_input_size`` once its here-document bodies are
        lifted out (see :func:`exceeds_input_limit`) comes back as that
        single :class:`SyntaxError_`, unparsed (see :func:`max_input_size`).
        """
        self._line_offset = first_line - 1
        self._line_gaps = []
        # The newline that ends the last line is not counted: a shell fed
        # line by line adds it to what was sent.
        limit = max_input_size() + text.endswith("\n")
        scanned = scan(text, max_heredoc=max_heredoc_size(), max_kept=limit)
        if scanned.too_long:
            return ParseResult([SyntaxError_(token="")])
        try:
            statements = self._parse_scanned(text, scanned)
        except RecursionError:
            # The statement builder recurses once per nesting level, so a few
            # hundred nested "(", "{", "!" or compound commands exhaust the
            # stack. bash runs them; Cowrie refuses the input as a syntax
            # error rather than let the exception end the session.
            self._log.info(
                "shell input nested too deeply to parse ({length} characters)",
                length=len(text),
            )
            return ParseResult([SyntaxError_(token="")])
        end = statements[-1] if statements else None
        if not isinstance(end, _OpenEnd):
            return ParseResult(statements)
        statements.pop()
        # Whatever is still open (a quote, "$(", "if", a loop), the lines
        # that come next belong to the open bodies first.
        incomplete = Incomplete(
            end.lineno,
            end.opener,
            scanned.open_bodies,
            line_continued=scanned.incomplete == "\\",
        )
        return ParseResult(statements, incomplete)

    def is_complete_line(self, line: str) -> bool:
        """Whether ``line`` on its own is a complete command list without a
        syntax error. Inside an open construct at a statement boundary, such
        a line adds a statement and cannot close the construct, so the shell
        can store it without parsing the construct again."""
        if line.lstrip(" \t").startswith(";"):
            return False
        result = self.parse(line + "\n")
        if result.incomplete is not None:
            return False
        return not any(
            isinstance(statement, SyntaxError_) for statement in result.statements
        )

    def _parse_scanned(self, text: str, scanned: ScanResult) -> list[Statement]:
        """Parse ``text`` as :meth:`parse` does, once the pre-scanner has
        lifted its here-document bodies out into ``scanned``."""
        if scanned.incomplete in ('"', "'", "`", ")", "}"):
            marker = _OpenEnd(
                token="",
                lineno=scanned.incomplete_line + self._line_offset,
                opener=scanned.incomplete,
            )
            return self._complete_before(text[: scanned.open_from], marker)
        if scanned.incomplete == "(":
            # bash reports an open "(" group like any unfinished compound.
            marker = _OpenEnd(token="", lineno=self._end_line(text))
            return self._complete_before(text[: scanned.open_from], marker)
        if scanned.truncated:
            self._log.info(
                "here-document body truncated to {limit} characters",
                limit=max_heredoc_size(),
            )
        line: str = scanned.stripped
        if scanned.cuts:
            line = SourceText(scanned.stripped, text, scanned.cuts)
        self._heredocs = scanned.heredocs
        self._line_gaps = scanned.line_gaps
        try:
            tree = _parser.parse(line, start="start")
        except (UnexpectedToken, UnexpectedCharacters) as error:
            if isinstance(error, UnexpectedToken) and error.token.type == "$END":
                # The grammar ran out of input mid-construct (a case item with
                # no esac after it): the backstop for anything the descent
                # below does not see.
                return [_OpenEnd(token="", lineno=self._end_line(line))]
            return [
                SyntaxError_(
                    token=self._unexpected_char(line, error),
                    lineno=self._source_line(error.line) + self._line_offset,
                )
            ]
        except LarkError:
            return [SyntaxError_(token="", lineno=self._end_line(line))]
        statements = self._split_statements(line, tree)
        if statements and isinstance(statements[-1], SyntaxError_):
            return statements
        if scanned.incomplete in ("heredoc", "\\"):
            # A here-document body runs to the end of the input, or the last
            # line continues onto one not yet read: the statements stand, and
            # a line-fed shell reads on while a whole-text one runs them.
            statements.append(
                _OpenEnd(
                    token="",
                    lineno=self._end_line(line),
                    opener=scanned.incomplete,
                )
            )
        return statements

    def _complete_before(self, text: str, marker: _OpenEnd) -> list[Statement]:
        """The statements of ``text``, the lines before the one an unfinished
        quote, substitution or group is on, followed by ``marker``: bash runs
        them before it reaches the end of the input. A syntax error in them
        comes first and ends the input, without ``marker``; a construct they
        leave open runs on into that line, so its statements are dropped."""
        if not text:
            return [marker]
        statements = self._parse_scanned(
            text, scan(text, max_heredoc=max_heredoc_size())
        )
        last = statements[-1] if statements else None
        if isinstance(last, _OpenEnd):
            statements.pop()
        elif isinstance(last, SyntaxError_):
            return statements
        return [*statements, marker]

    def _end_line(self, line: str) -> int:
        """The line bash reports an unexpected end of input on: the one after
        the last."""
        last = len(line.rstrip("\n").split("\n"))
        return self._source_line(last) + 1 + self._line_offset

    def _source_line(self, line: int) -> int:
        """The line in the original text of ``line`` of the stripped one, which
        lacks the lines of here-document bodies."""
        gaps = self._line_gaps
        at = bisect.bisect_right(gaps, line, key=itemgetter(0))
        return line + gaps[at - 1][1] if at else line

    def _node_line(self, node: Tree[Token] | Token | None) -> int:
        """The 1-based source line a grammar node starts on, or 0."""
        if isinstance(node, Token):
            line = self._source_line(node.line) if node.line else 0
            return line + self._line_offset if line else 0
        if isinstance(node, Tree) and not node.meta.empty:
            return self._source_line(node.meta.line) + self._line_offset
        return 0

    @staticmethod
    def _unexpected_char(
        line: str, error: UnexpectedToken | UnexpectedCharacters
    ) -> str:
        """The token bash names for input the grammar rejects outright: a
        ")", case item terminator or "esac" with nothing to close. Anything
        else gets the generic "unexpected end of file"."""
        rest = line[error.pos_in_stream :]
        for token in (";;&", ";;", ";&", ")"):
            if rest.startswith(token):
                return token
        if re.match(r"esac(?=[ \t\r\n|&;<>()]|$)", rest):
            return "esac"
        return ""

    # -- statement splitting ------------------------------------------------

    def _split_statements(self, line: str, tree: Tree[Token]) -> list[Statement]:
        """Recursive-descent parse of the flat token stream into statements."""
        cursor = _Cursor(list(tree.children))
        return self._parse_list(line, cursor, stop=frozenset())

    @staticmethod
    def _token_type(node: Tree[Token] | Token | None) -> str | None:
        return node.type if isinstance(node, Token) else None

    def _is_separator(self, node: Tree[Token] | Token | None) -> bool:
        return self._token_type(node) in _STATEMENT_END

    def _separator_op(self, node: Tree[Token] | Token) -> str:
        """The join operator a separator implies: && / || keep their meaning;
        ``;``, a newline and ``&`` all sequence without gating."""
        if self._token_type(node) == "SEP":
            assert isinstance(node, Token)
            return str(node.value)
        return ";"  # NEWLINE, AMP

    def _word_literal(self, node: Tree[Token] | Token | None) -> str | None:
        """Return the text of a word that is a single unquoted literal atom, else
        None. Keywords are recognised only through this, so a quoted or expanded
        word (``'for'``, ``$kw``) is never treated as reserved."""
        if not isinstance(node, Tree) or node.data != "word":
            return None
        if len(node.children) != 1:
            return None
        atom = node.children[0]
        if isinstance(atom, Token) and atom.type == "LITERAL":
            return str(atom.value)
        return None

    def _keyword(self, node: Tree[Token] | Token | None) -> str | None:
        text = self._word_literal(node)
        return text if text in _RESERVED else None

    def _parse_list(
        self, line: str, cursor: _Cursor, stop: frozenset[str]
    ) -> list[Statement]:
        """Parse statements separated by ``;`` / newline / ``&`` / ``&&`` /
        ``||`` until a reserved stop word or the end of input."""
        statements: list[Statement] = []
        pending_op: str | None = None
        seen = False
        # Index of the first statement on the current input line: bash rejects
        # a line with a syntax error as a whole, but has run the lines before.
        line_start = 0

        while True:
            # Consume the separators between statements, tracking the operator
            # that will join the next statement to the previous one.
            # What ended the last statement: None directly after it, then the
            # type of the separator read last.
            ended_by: str | None = None
            while self._is_separator(cursor.peek()):
                separator = cursor.next()
                kind = self._token_type(separator)
                if kind == "NEWLINE" and pending_op not in ("&&", "||"):
                    # A newline after && / || continues the line.
                    line_start = len(statements)
                value = self._separator_op(separator)
                if kind == "AMP":
                    value = "&"
                # A "&" ends the list directly before it, and no other
                # operator may follow it on the line ("a & ; b", "& a").
                misplaced = (
                    (not seen or ended_by is not None)
                    if kind == "AMP"
                    else (kind == "SEP" and ended_by == "AMP")
                )
                if misplaced:
                    del statements[line_start:]
                    statements.append(
                        SyntaxError_(token=value, lineno=self._node_line(separator))
                    )
                    return statements
                ended_by = kind
                if kind == "AMP":
                    line_start = min(line_start, self._background(statements))
                    pending_op = ";"
                    continue
                if value in ("&&", "||"):
                    if not seen:
                        # A leading && / || is a bash syntax error.
                        statements.append(
                            SyntaxError_(token=value, lineno=self._node_line(separator))
                        )
                        return statements
                    pending_op = value
                elif pending_op not in ("&&", "||"):
                    pending_op = ";"

            node = cursor.peek()
            if node is None:
                if seen and pending_op in ("&&", "||"):
                    # The input ends after && / ||: bash reads on for the
                    # command the operator needs, and runs none of the line.
                    del statements[line_start:]
                    statements.append(_OpenEnd(token="", lineno=self._end_line(line)))
                break
            keyword = self._keyword(node)
            if keyword in stop:
                break
            if keyword in _CLOSERS:
                del statements[line_start:]
                statements.append(
                    SyntaxError_(token=keyword, lineno=self._node_line(node))
                )
                return statements

            statement = self._parse_statement(
                line, cursor, pending_op if seen else None
            )
            statements.append(statement)
            seen = True
            pending_op = None
            if isinstance(statement, SyntaxError_):
                if isinstance(statement, _OpenEnd):
                    # bash reports an unexpected end of file after the
                    # last line, and runs none of the line it started on.
                    del statements[line_start:-1]
                    statement.lineno = self._end_line(line)
                elif not statement.lineno:
                    # The token found, or, for a `newline' with the input
                    # run out, the line that ended.
                    statement.lineno = (
                        self._node_line(cursor.peek())
                        or self._node_line(cursor.peek(-1))
                        or self._end_line(line)
                    )
                return statements

        return statements

    @staticmethod
    def _background(statements: list[Statement]) -> int:
        """Wrap the and-or list that ends ``statements`` ("a && b" in
        "x; a && b &") in a background :class:`Subshell`, as the "&" after it
        asks, and return the index it now has."""
        start = len(statements) - 1
        while start > 0:
            last = statements[start]
            if isinstance(last, SyntaxError_) or last.op not in ("&&", "||"):
                break
            start -= 1
        group = statements[start:]
        first = group[0]
        assert not isinstance(first, SyntaxError_)
        op, first.op = first.op, None
        statements[start:] = [Subshell(statements=group, op=op, background=True)]
        return start

    def _parse_statement(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        """One statement: a command, or a pipeline of commands joined by ``|``.

        A newline may follow a ``|`` (bash keeps reading the pipeline on the
        next line); a ``|`` with no command on either side is a syntax error.
        """
        if self._word_literal(cursor.peek()) == "!":
            return self._parse_negation(line, cursor, op)
        if self._token_type(cursor.peek()) == "PIPE":
            return SyntaxError_(token="|")
        stages = [self._parse_command(line, cursor, op)]
        while self._token_type(cursor.peek()) == "PIPE":
            if isinstance(stages[-1], SyntaxError_):
                break
            cursor.next()  # "|"
            while self._token_type(cursor.peek()) == "NEWLINE":
                cursor.next()
            node = cursor.peek()
            if node is None:
                # The input ends after the "|": bash reads on for the stage.
                return _OpenEnd(token="")
            if isinstance(node, Token) and node.type in _STAGE_END:
                # An operator where the stage should be: "a | | b", "a | ; b".
                return SyntaxError_(token=str(node.value))
            stages.append(self._parse_command(line, cursor, None))
        if len(stages) == 1:
            return stages[0]
        if isinstance(stages[-1], SyntaxError_):
            return stages[-1]
        first = stages[0]
        assert not isinstance(first, SyntaxError_)
        first.op = None  # the join operator belongs to the pipeline
        return Pipeline(stages=stages, op=op)

    def _parse_negation(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        """``! pipeline``. Like the other reserved words, ``!`` is recognised
        only as an unquoted word of its own at the start of a statement, so
        ``echo !``, ``'!' cmd`` and ``!cmd`` are unchanged. A bare ``!``
        before ``;``, ``&``, a newline or the end of the input negates an empty
        command (status 1), as in bash; ``&&``, ``||`` or a closing reserved
        word straight after it is a syntax error.
        """
        cursor.next()  # "!"
        node = cursor.peek()
        token_type = self._token_type(node)
        if node is None or token_type in ("NEWLINE", "AMP"):
            return Negation(statement=None, op=op)
        if token_type == "SEP":
            assert isinstance(node, Token)
            if node.value == ";":
                return Negation(statement=None, op=op)
            return SyntaxError_(token=str(node.value))
        keyword = self._keyword(node)
        if keyword in _CLOSERS:
            return SyntaxError_(token=keyword)
        statement = self._parse_statement(line, cursor, None)
        if isinstance(statement, SyntaxError_):
            return statement
        return Negation(statement=statement, op=op)

    def _parse_command(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        """One command: a simple command or a compound command, with any
        redirection that follows a compound (`(...) > f`, `done 2>&1`)
        attached to it so the runtime can apply it to the whole group."""
        statement = self._parse_command_head(line, cursor, op)
        if isinstance(statement, REDIRECTABLE):
            redirections = self._collect_redirections(line, cursor)
            if redirections is not None:
                statement.redirections = redirections
        return statement

    def _parse_command_head(
        self, line: str, cursor: _Cursor, op: str | None
    ) -> Statement:
        node = cursor.peek()

        if isinstance(node, Tree) and node.data == "subshell":
            cursor.next()
            after = cursor.peek()
            if isinstance(after, Tree):
                # A word or another group directly after ")" -- bash reports
                # a syntax error near that token. A redirection ("(a) > f")
                # is a REDIR/IO_REDIR token, not a Tree, and is collected by
                # _parse_command instead.
                if after.data == "subshell":
                    return SyntaxError_(token=self._error_token(line, after))
                return SyntaxError_(token=self._word_source(line, after))
            return Subshell(statements=self._subshell_statements(line, node), op=op)

        if isinstance(node, Tree) and node.data == "case_clause":
            cursor.next()
            return self._case_clause(line, node, op)

        keyword = self._keyword(node)
        if keyword == "for":
            return self._parse_for(line, cursor, op)
        if keyword == "if":
            return self._parse_if(line, cursor, op)
        if keyword in ("while", "until"):
            return self._parse_while(line, cursor, op, until=keyword == "until")
        if keyword == "case":
            # The grammar did not recognise a complete case clause here: with
            # no "esac" anywhere after it the clause is still being written
            # ("case x in"), otherwise something after "case" is misplaced.
            cursor.next()
            if cursor.peek() is not None and not self._esac_ahead(cursor):
                return _OpenEnd(token="")
            return SyntaxError_(token=self._unexpected(line, cursor))
        if keyword == "{":
            return self._parse_brace_group(line, cursor, op)
        if keyword == "function":
            return self._parse_function_keyword(line, cursor, op)
        if self._looks_like_funcdef(cursor):
            return self._parse_function(line, cursor, op)

        return self._parse_simple(line, cursor, op)

    def _collect_redirections(self, line: str, cursor: _Cursor) -> Command | None:
        """Gather the redirections that follow a compound command as a
        :class:`Command` of operator strings and target words, or None if
        there are none. The runtime evaluates and applies them like a simple
        command's own redirections."""
        items: list[str | Tree[Token] | HereDoc] = []
        while self._token_type(cursor.peek()) in ("REDIR", "IO_REDIR"):
            operator = cursor.next()
            assert isinstance(operator, Token)
            target = cursor.peek()
            heredoc = self._heredoc_for(operator)
            if heredoc is not None and isinstance(target, Tree):
                cursor.next()
                items.append(heredoc)
                continue
            items.append(str(operator.value))
            if isinstance(target, Tree) and target.data == "word":
                items.append(cursor.next())
        if not items:
            return None
        return Command(items=items, line=line)

    def _heredoc_for(self, operator: Token) -> HereDoc | None:
        """The here-document a ``<<`` / ``<<-`` operator token (with or
        without a leading fd) introduces, with its fd filled in; None for any
        other redirection, or when the pre-scanner found no delimiter word
        after it (the grammar then reports the syntax error)."""
        value = str(operator.value)
        op = value.lstrip("0123456789")
        if op not in ("<<", "<<-") or operator.start_pos is None:
            return None
        heredoc = self._heredocs.get(operator.start_pos + len(value) - len(op))
        if heredoc is not None:
            heredoc.fd = int(value[: len(value) - len(op)] or 0)
        return heredoc

    def _parse_simple(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        """Gather one simple command up to the next ``|`` or statement end."""
        units: list[Tree[Token] | Token] = []
        while True:
            node = cursor.peek()
            if node is None or self._token_type(node) in _STAGE_END:
                break
            # A "(...)" that survived as a unit here is a subshell in the middle
            # of a command -- a bash syntax error reported on the "(" token.
            if isinstance(node, Tree) and node.data == "subshell":
                return SyntaxError_(token=self._error_token(line, node))
            # Likewise a case clause, which bash rejects at the pattern's ")",
            # and a "()" after an argument ("echo f()"), rejected at the "(".
            if isinstance(node, Tree) and node.data == "case_clause":
                return SyntaxError_(token=")")
            if self._token_type(node) == "FUNC_PARENS":
                return SyntaxError_(token="(")
            units.append(cursor.next())
        if units and self._token_type(units[-1]) in ("REDIR", "IO_REDIR"):
            # A redirection with an operator where its target should be:
            # bash names it ("|", ";", "&&" ...), or `newline'.
            if isinstance(node, Token) and node.type != "NEWLINE":
                return SyntaxError_(token=str(node.value))
            return SyntaxError_(token="newline")
        return self._make_command(line, units, op)

    def _make_command(
        self, line: str, units: list[Tree[Token] | Token], op: str | None
    ) -> Statement:
        # A redirection operator must be followed by a target word. A redirect at
        # the end of a statement, or directly before another operator, is a bash
        # syntax error (e.g. `echo >` reports the unexpected token `newline').
        # Keep the structure; words are evaluated later by evaluate(). An
        # operator token (PIPE / AMP / REDIR / IO_REDIR) is a fixed string,
        # except "<<WORD", which the pre-scanner's HereDoc stands in for.
        items: list[str | Tree[Token] | HereDoc] = []
        skip = False
        for i, unit in enumerate(units):
            if skip:
                skip = False
                continue
            if isinstance(unit, Token) and unit.type in ("REDIR", "IO_REDIR"):
                target = units[i + 1] if i + 1 < len(units) else None
                if target is None:
                    return SyntaxError_(token="newline")
                if isinstance(target, Token):
                    return SyntaxError_(token=target.value)
                heredoc = self._heredoc_for(unit)
                if heredoc is not None:
                    items.append(heredoc)
                    skip = True
                    continue
            items.append(unit.value if isinstance(unit, Token) else unit)
        return Command(items=items, line=line, op=op, lineno=self._node_line(units[0]))

    # -- compound commands --------------------------------------------------

    def _parse_for(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        cursor.next()  # "for"
        name = self._word_literal(cursor.peek())
        if name is None or not _NAME_RE.match(name):
            return SyntaxError_(token=self._unexpected(line, cursor))
        cursor.next()  # NAME

        words: list[Tree[Token]] = []
        if self._keyword(cursor.peek()) == "in":
            cursor.next()  # "in"
            while True:
                node = cursor.peek()
                if node is None or self._is_separator(node):
                    break
                if self._keyword(node) == "do":
                    break
                if isinstance(node, Tree) and node.data == "word":
                    cursor.next()
                    words.append(node)
                    continue
                break

        self._skip_separators(cursor)
        if self._keyword(cursor.peek()) != "do":
            return self._unexpected_error(line, cursor)
        cursor.next()  # "do"
        body = self._parse_list(line, cursor, stop=frozenset({"done"}))
        error = self._expect(cursor, "done")
        if error is not None:
            return error
        items = Command(items=list(words), line=line)
        return ForClause(var=name, items=items, body=body, op=op)

    def _parse_if(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        cursor.next()  # "if"
        branches: list[tuple[list[Statement], list[Statement]]] = []
        while True:
            condition = self._parse_list(line, cursor, stop=frozenset({"then"}))
            error = self._expect(cursor, "then")
            if error is not None:
                return error
            body = self._parse_list(
                line, cursor, stop=frozenset({"elif", "else", "fi"})
            )
            branches.append((condition, body))
            if self._keyword(cursor.peek()) == "elif":
                cursor.next()
                continue
            break

        else_body: list[Statement] | None = None
        if self._keyword(cursor.peek()) == "else":
            cursor.next()
            else_body = self._parse_list(line, cursor, stop=frozenset({"fi"}))

        error = self._expect(cursor, "fi")
        if error is not None:
            return error
        return IfClause(branches=branches, else_body=else_body, op=op)

    def _parse_while(
        self, line: str, cursor: _Cursor, op: str | None, until: bool
    ) -> Statement:
        cursor.next()  # "while" / "until"
        condition = self._parse_list(line, cursor, stop=frozenset({"do"}))
        error = self._expect(cursor, "do")
        if error is not None:
            return error
        body = self._parse_list(line, cursor, stop=frozenset({"done"}))
        error = self._expect(cursor, "done")
        if error is not None:
            return error
        return WhileClause(condition=condition, body=body, until=until, op=op)

    def _case_clause(self, line: str, tree: Tree[Token], op: str | None) -> Statement:
        """Build a :class:`CaseClause` from the grammar's ``case_clause`` tree."""
        word: Tree[Token] | None = None
        items: list[tuple[list[str], list[Statement]]] = []
        terminators: list[str] = []
        for child in tree.children:
            if not isinstance(child, Tree):
                continue  # the case / in / esac keywords
            if child.data == "word":
                word = child
            elif child.data == "case_item":
                items.append(self._case_item(line, child))
                terminators.append(
                    next(
                        (
                            str(node)
                            for node in child.children
                            if self._token_type(node) == "DSEMI"
                        ),
                        ";;",
                    )
                )
        assert word is not None
        return CaseClause(
            word=Command(items=[word], line=line),
            items=items,
            terminators=terminators,
            op=op,
        )

    def _case_item(
        self, line: str, item: Tree[Token]
    ) -> tuple[list[str], list[Statement]]:
        """The raw pattern strings and parsed body of one ``pat[|pat]*) body ;;``."""
        patterns: list[str] = []
        body: list[Statement] = []
        for child in item.children:
            if not isinstance(child, Tree):
                continue  # "(", ")" and ";;"
            if child.data == "case_patterns":
                patterns = [
                    self._word_source(line, node)
                    for node in child.children
                    if isinstance(node, Tree) and node.data == "word"
                ]
            elif child.data == "start":
                body = self._split_statements(line, child)
        return patterns, body

    def _parse_brace_group(
        self, line: str, cursor: _Cursor, op: str | None
    ) -> Statement:
        cursor.next()  # "{"
        body = self._parse_list(line, cursor, stop=frozenset({"}"}))
        error = self._expect(cursor, "}")
        if error is not None:
            return error
        return BraceGroup(statements=body, op=op)

    def _looks_like_funcdef(self, cursor: _Cursor) -> bool:
        """Detect ``name ()`` at command position."""
        name = self._word_literal(cursor.peek())
        if name is None or not _NAME_RE.match(name):
            return False
        return self._token_type(cursor.peek(1)) == "FUNC_PARENS"

    def _parse_function(self, line: str, cursor: _Cursor, op: str | None) -> Statement:
        name = self._word_literal(cursor.next())
        assert name is not None
        self._consume_empty_parens(cursor)
        return self._finish_function(line, cursor, name, op)

    def _parse_function_keyword(
        self, line: str, cursor: _Cursor, op: str | None
    ) -> Statement:
        cursor.next()  # "function"
        name = self._word_literal(cursor.peek())
        if name is None or not _NAME_RE.match(name):
            return SyntaxError_(token=self._unexpected(line, cursor))
        cursor.next()  # NAME
        self._consume_empty_parens(cursor)
        return self._finish_function(line, cursor, name, op)

    def _consume_empty_parens(self, cursor: _Cursor) -> None:
        if self._token_type(cursor.peek()) == "FUNC_PARENS":
            cursor.next()

    def _finish_function(
        self, line: str, cursor: _Cursor, name: str, op: str | None
    ) -> Statement:
        self._skip_separators(cursor)
        if self._keyword(cursor.peek()) != "{":
            return self._unexpected_error(line, cursor)
        group = self._parse_brace_group(line, cursor, None)
        if isinstance(group, SyntaxError_):
            return group
        assert isinstance(group, BraceGroup)
        return FunctionDef(name=name, body=group.statements, op=op)

    # -- parser helpers -----------------------------------------------------

    def _skip_separators(self, cursor: _Cursor) -> None:
        while self._is_separator(cursor.peek()):
            cursor.next()

    def _expect(self, cursor: _Cursor, keyword: str) -> Statement | None:
        if self._keyword(cursor.peek()) != keyword:
            return self._unexpected_error("", cursor)
        cursor.next()
        return None

    def _unexpected_error(self, line: str, cursor: _Cursor) -> SyntaxError_:
        """The error for a construct that needed another word here: a
        syntax error naming the token found, or, with the input run out, an
        :class:`_OpenEnd` (bash reads on: `for i` and `f() {` wait for more,
        `for` alone does not -- its callers report that themselves)."""
        if cursor.peek() is None:
            return _OpenEnd(token="")
        return SyntaxError_(token=self._unexpected(line, cursor))

    def _esac_ahead(self, cursor: _Cursor) -> bool:
        """Whether an ``esac`` is still to come: the grammar only lexes one
        as ESAC (bare, or an ``esac_arg`` word), never as a LITERAL."""
        for node in cursor.tokens[cursor.pos :]:
            if isinstance(node, Token) and node.type == "ESAC":
                return True
            if (
                isinstance(node, Tree)
                and node.data == "word"
                and any(
                    isinstance(child, Token) and child.type == "ESAC"
                    for child in node.children
                )
            ):
                return True
        return False

    def _unexpected(self, line: str, cursor: _Cursor) -> str:
        node = cursor.peek()
        if node is None or self._token_type(node) == "NEWLINE":
            return "newline"
        if isinstance(node, Token):
            return str(node.value)
        if node.data == "word":
            return self._word_source(line, node) or "newline"
        return "newline"

    def _word_source(self, line: str, word: Tree[Token]) -> str:
        """The raw source text of a word, for keywords and case patterns."""
        if not line or word.meta.empty:
            literal = self._word_literal(word)
            return literal if literal is not None else ""
        return self._slice(line, word.meta.start_pos, word.meta.end_pos)

    @staticmethod
    def _slice(line: str, start: int, end: int) -> str:
        """``line[start:end]`` in the text the trees point into -- taken from
        the original input, here-document bodies included, when the parser
        worked on a stripped copy (see :class:`SourceText`), so a ``$(cat
        <<EOF ...)`` re-parses with its body."""
        if isinstance(line, SourceText):
            return line.original[line.to_original(start) : line.to_original(end)]
        return line[start:end]

    # -- word evaluation ----------------------------------------------------

    async def evaluate(self, command: Command, *, split: bool = True) -> list[str]:
        """Expand a command's words against the live context, now.

        Operator strings pass through; each word tree is evaluated against the
        current shell (variables, command substitution) into its fields. An
        unquoted expansion splits on whitespace and vanishes when empty, as in
        bash. Leading assignments, ``NAME=value`` arguments of declaration
        builtins (``export`` ...) and redirection targets stay one field, as
        does every word when ``split`` is false (a ``case`` word). A command
        substitution suspends the expansion until its subshell finishes, as
        bash blocks on the substitution pipe; substitutions therefore run left
        to right, each to completion before the next. A here-document, and a
        here-string's word with a newline appended, become a
        :class:`HereDocBody` token carrying the fd it feeds.
        """
        self._matching = matching.MatchBudget()
        tokens: list[str] = []
        leading = True  # still in the NAME=value words before the command
        declaration = False
        redirect_target = False
        here_string_fd: int | None = None  # a "<<<" awaiting its word
        for item in command.items:
            if isinstance(item, HereDoc):
                tokens.append(await self._eval_heredoc(item))
                continue
            if isinstance(item, str):
                op = item.lstrip("0123456789")
                if op == "<<<":
                    here_string_fd = int(item[: len(item) - len(op)] or 0)
                else:
                    tokens.append(item)
                redirect_target = "<" in item or ">" in item
                continue
            assignment = self._is_assignment(item)
            whole = (
                not split
                or redirect_target
                or (assignment and (leading or declaration))
            )
            redirect_target = False
            fields = await self._eval_word(
                command.line, item, split=not whole, assignment=assignment
            )
            if here_string_fd is not None:
                tokens.append(HereDocBody("".join(fields) + "\n", fd=here_string_fd))
                here_string_fd = None
                continue
            if leading and not assignment and fields:
                leading = False
                declaration = fields[0] in _DECLARATION_BUILTINS
            tokens.extend(Field(value) for value in fields)
        return tokens

    async def _eval_heredoc(self, heredoc: HereDoc) -> HereDocBody:
        """The body a here-document feeds its command: literal under a quoted
        delimiter, otherwise expanded like the inside of double quotes (a
        body past max_input_size is kept literal rather than parsed)."""
        text = heredoc.body
        if heredoc.expand and len(text) <= max_input_size():
            text = await self._expand_heredoc(text)
        elif heredoc.expand:
            self._log.info(
                "here-document body of {length} characters left unexpanded",
                length=len(text),
            )
        return HereDocBody(text, fd=heredoc.fd)

    async def _expand_heredoc(self, text: str) -> str:
        """Parameter and command substitution over a here-document body, by
        the grammar's ``heredoc_body`` rule. A backslash is removed before
        ``$``, `````, ``\\`` and a newline (a line continuation) and kept
        before anything else."""
        try:
            tree = _parser.parse(text, start="heredoc_body")
        except LarkError:
            # An unbalanced "$(" in the body: bash would report it, Cowrie
            # feeds the body as written.
            return text
        parts: list[str] = []
        for part in tree.children:
            if isinstance(part, Token):
                if part.type == "HD_ESC":
                    escaped = str(part.value)[1:]
                    if escaped in ("$", "`", "\\"):
                        parts.append(escaped)
                    elif escaped.endswith("\n"):
                        pass
                    else:
                        parts.append(str(part.value))
                else:  # HD_TEXT, BARE_DOLLAR
                    parts.append(str(part.value))
            else:
                parts.append(await self._eval_expansion(text, part))
        return "".join(parts)

    @staticmethod
    def _is_assignment(word: Tree[Token]) -> bool:
        """Whether a word is NAME=value: its first atom is a literal NAME=."""
        first = word.children[0] if word.children else None
        return (
            isinstance(first, Token)
            and first.type == "LITERAL"
            and _ASSIGNMENT_PREFIX.match(first) is not None
        )

    async def _eval_word(
        self, line: str, word: Tree[Token], *, split: bool, assignment: bool = False
    ) -> list[str]:
        """Evaluate a word to its fields.

        Literal and quoted text joins the field it is in; an unquoted
        expansion's result is split on whitespace when ``split`` is set. A
        word made only of empty unquoted expansions yields no field at all,
        like ``echo $unset`` or ``$(true)``, while a quoted empty string
        (``""``) is a field. A ``"$@"`` ends a field at each boundary between
        positional parameters; where the word stays one field, those
        boundaries become spaces, as in ``x="$@"``. Tilde-prefixes in the
        word's unquoted literal text are expanded first (``assignment`` marks
        a NAME=value word, see :meth:`_tildes`).
        """
        pieces: list[tuple[str, bool] | None] = []
        last = len(word.children) - 1
        for index, atom in enumerate(word.children):
            if isinstance(atom, Token) and atom.type == "LITERAL" and "~" in atom:
                text = self._tildes(
                    str(atom.value), index == 0, index == last, assignment
                )
                pieces.append((text, False))
                continue
            if isinstance(atom, Tree) and atom.data == "dq":
                segments = await self._eval_dquoted(line, atom)
                if not segments:
                    # A "$@" with no positional parameters: no text at all,
                    # like an empty unquoted expansion.
                    pieces.append(("", True))
                for i, segment in enumerate(segments):
                    if i:
                        pieces.append(None)
                    pieces.append((segment, False))
                continue
            unquoted = isinstance(atom, Tree) and atom.data in _UNQUOTED_EXPANSIONS
            pieces.append((await self._eval_atom(line, atom), unquoted))
        if not split:
            if all(piece is not None and piece[1] and not piece[0] for piece in pieces):
                return []
            return ["".join(" " if piece is None else piece[0] for piece in pieces)]
        return self._split_fields(pieces)

    def _tildes(self, text: str, first: bool, last: bool, assignment: bool) -> str:
        """Expand the tilde-prefixes in one unquoted literal of a word.

        A tilde-prefix is a ``~`` and the characters after it up to the
        first ``/`` or ``:``. It starts a word; in a NAME=value word (an
        assignment, or an argument that looks like one, as bash outside
        POSIX mode allows) it may also start the value or follow a ``:``
        (``PATH=~/bin:~/sbin``). A prefix that runs on into a
        quoted or expanded part of the word is not expanded (``~"/x"``,
        ``'~'``), and neither is one :meth:`ShellContext.expand_tilde` has no
        directory for (``~nosuchuser``). The result is not split.
        """
        starts: list[int] = []
        if assignment:
            # The value starts after the first "=", in the word's first atom.
            value = text.index("=") + 1 if first else 0
            if first and text.startswith("~", value):
                starts.append(value)
            starts.extend(
                i + 1
                for i in range(value, len(text) - 1)
                if text[i] == ":" and text[i + 1] == "~"
            )
        elif first and text.startswith("~"):
            starts.append(0)
        for start in sorted(set(starts), reverse=True):
            end = next(
                (i for i in range(start + 1, len(text)) if text[i] in "/:"), len(text)
            )
            if end == len(text) and not last:
                continue
            directory = self.context.expand_tilde(text[start + 1 : end])
            if directory is not None:
                text = text[:start] + directory + text[end:]
        return text

    @staticmethod
    def _split_fields(pieces: list[tuple[str, bool] | None]) -> list[str]:
        """Join a word's pieces into fields, splitting unquoted expansions.

        ``pieces`` pairs each atom's text with whether it came from an unquoted
        expansion; ``None`` marks a ``"$@"`` parameter boundary, which always
        ends the current field. Whitespace inside unquoted text ends the
        current field; other text, and any quoted text even when empty,
        extends it.
        """
        fields: list[str] = []
        current = ""
        started = False
        for piece in pieces:
            if piece is None:
                fields.append(current)
                current = ""
                started = False
                continue
            text, unquoted = piece
            if not unquoted:
                current += text
                started = True
                continue
            for char in text:
                if char in _IFS_WHITESPACE:
                    if started:
                        fields.append(current)
                        current = ""
                        started = False
                else:
                    current += char
                    started = True
        if started:
            fields.append(current)
        return fields

    async def _eval_atom(self, line: str, atom: Tree[Token] | Token) -> str:
        if isinstance(atom, Token):
            if atom.type == "ESC":
                # Unquoted backslash escape: the backslash is removed.
                return str(atom.value)[1:]
            return str(atom.value)

        if atom.data == "sq":
            return self._leaf_value(atom)[1:-1]  # strip surrounding quotes
        return await self._eval_expansion(line, atom)

    async def _eval_expansion(self, source: str, node: Tree[Token]) -> str:
        """Expand one ``$``-expansion or backtick substitution found in
        ``source`` -- unquoted, inside double quotes or in a here-document
        body -- and report the size of its result to the shell."""
        if node.data == "dollar_var" or node.data == "dollar_brace":
            return self._charge(self._expand_embedded(node))
        if node.data == "param_op":
            return self._expand_param_op(node)
        if node.data == "arith":
            return self._charge(await self._eval_arith(node))
        if node.data == "cmdsub":
            return self._charge(
                await self.context.command_substitution(
                    self._group_source(source, node)
                )
            )
        if node.data == "backtick":
            return self._charge(
                await self.context.command_substitution(
                    self._backtick_source(source, node)
                )
            )
        return ""

    def _charge(self, text: str) -> str:
        """Report the size of an expansion's result to the shell and return
        the result."""
        self.context.charge_expansion(len(text))
        return text

    async def _eval_dquoted(self, line: str, dq: Tree[Token]) -> list[str]:
        """Evaluate a double-quoted string to its segments.

        It is one segment, except that ``$@`` expands each positional
        parameter to a segment of its own: text before it joins the first
        parameter, text after it the last. A string of only ``$@`` with no
        positional parameters has no segments at all, so ``"$@"`` then
        yields no word.
        """
        segments = [""]
        only_at = True
        for part in dq.children:
            if isinstance(part, Tree) and self._is_at(part):
                params = self._positional_params()
                if params:
                    self._charge("".join(params))
                    segments[-1] += params[0]
                    segments.extend(params[1:])
                continue
            only_at = False
            segments[-1] += await self._eval_dquoted_part(line, part)
        if only_at and dq.children and not self._positional_params():
            return []
        return segments

    async def _eval_dquoted_part(self, line: str, part: Tree[Token] | Token) -> str:
        if isinstance(part, Token):
            if part.type in ("DQ_TEXT", "BARE_DOLLAR"):
                return str(part.value)
            if part.type == "DQ_ESC":
                return self._unescape_dq(part.value)
            return ""
        return await self._eval_expansion(line, part)

    async def _eval_arith(self, node: Tree[Token]) -> str:
        """Evaluate a ``$((...))``: expand the ``$name`` references and
        command substitutions in it, as inside double quotes, then compute
        it. A rejected expression raises
        :class:`~cowrie.shell.arithmetic.ArithmeticExpansionError`."""
        expression = await self._expand_heredoc(self._leaf_value(node)[3:-2])
        return str(arithmetic.evaluate(expression, self.context.get_variable))

    def _is_at(self, node: Tree[Token]) -> bool:
        """Whether a node is the ``$@`` special parameter."""
        return (
            node.data in ("dollar_var", "dollar_brace")
            and self._var_name(node)[1] == "@"
        )

    def _positional_params(self) -> list[str]:
        """The positional parameters $1..$#, in order."""
        count = self.context.get_variable("#")
        if count is None or not count.isdigit():
            return []
        return [
            self.context.get_variable(str(i)) or "" for i in range(1, int(count) + 1)
        ]

    def _unescape_dq(self, text: str) -> str:
        # Inside double quotes a backslash is literal unless it precedes one of
        # \ " $ ` ; only then is it removed.
        if len(text) == 2 and text[1] in '\\"$`':
            return text[1]
        return text

    def _expand_embedded(self, node: Tree[Token]) -> str:
        """Expand a ``$VAR`` reference that is embedded in a larger word.

        A set variable expands to its value (empty included); an unset
        reference expands to the empty string, as bash does for an unquoted or
        double-quoted reference. A single-quoted reference is kept literal by
        the grammar (it never reaches here), so quoted awk/sed field references
        still survive.
        """
        special = self._special_param(node)
        if special is not None:
            return special
        value = self.context.get_variable(self._var_name(node)[0])
        if value is None:
            return ""
        return value

    def _expand_param_op(self, node: Tree[Token]) -> str:
        """Expand a ``${...}`` that carries an operator (see PARAM_OP).

        ``${#x}`` is the length of the value. ``#`` / ``##`` remove the
        shortest / longest prefix matching the operand, ``%`` / ``%%`` the
        shortest / longest suffix; the operand is a pattern, matched like a
        ``case`` pattern. ``-`` gives the operand for an unset parameter and
        ``+`` for a set one; with a colon an empty value counts as unset.
        ``/a/b`` replaces the first match of the pattern ``a`` with ``b``,
        ``//a/b`` every match, ``/#a/b`` and ``/%a/b`` a match at the start or
        the end; each match is the longest, and without ``/b`` it is removed.
        """
        body = self._leaf_value(node)[2:-1]
        if body.startswith("#"):
            return self._charge(str(len(self.context.get_variable(body[1:]) or "")))
        match = _PARAM_OP.fullmatch(body)
        assert match is not None
        name, operator, operand = match.groups()
        value = self.context.get_variable(name)
        if operator[-1] in "-+":
            is_set = bool(value) if operator[0] == ":" else value is not None
            if operator[-1] == "-":
                return self._charge((value or "") if is_set else operand)
            return self._charge(operand if is_set else "")
        value = value or ""
        if operator[0] == "/":
            return self._substitute(value, operator == "//", operand)
        return self._charge(self._trim(value, operator, operand))

    def _substitute(self, value: str, every: bool, operand: str) -> str:
        """``${x/a/b}`` (``every`` for ``${x//a/b}``) on ``value``: replace the
        longest match of the pattern ``a`` with ``b``, in which ``&`` stands
        for the matched text, as bash 5.2 does. A ``#`` or ``%`` before the
        pattern of a single replacement ties it to the start or the end.

        The size of the result is charged before it is built, because a short
        replacement can make it many times as long as the value."""
        # A "/" that comes first belongs to the pattern: ${path////_}.
        end = operand.find("/", 1)
        pattern, replacement = (
            (operand, "") if end < 0 else (operand[:end], operand[end + 1 :])
        )
        anchor = ""
        if not every and pattern[:1] in ("#", "%"):
            anchor, pattern = pattern[0], pattern[1:]
        elif not pattern:
            return self._charge(value)
        if any(char in pattern for char in "*?["):
            kept, matched = self._split_glob(value, every, anchor, pattern)
        else:
            kept = _split_literal(value, every, anchor, pattern)
            matched = [pattern] * (len(kept) - 1)

        references = replacement.count("&")
        fixed = len(replacement) - references
        self.context.charge_expansion(
            sum(map(len, kept))
            + fixed * len(matched)
            + references * sum(map(len, matched))
        )
        out = [kept[0]]
        for text, rest in zip(matched, kept[1:], strict=True):
            out += (replacement.replace("&", text), rest)
        return "".join(out)

    def _split_glob(
        self, value: str, every: bool, anchor: str, pattern: str
    ) -> tuple[list[str], list[str]]:
        """``value`` cut at the matches of a glob pattern, and the text of
        each match. A pattern that is malformed or has used up the command's
        matching time matches nothing more."""
        source = f"(?s:{_glob_regex(pattern)})"
        if anchor == "#":
            source = rf"\A{source}"
        elif anchor == "%":
            source = rf"{source}\Z"
        kept: list[str] = []
        matched: list[str] = []
        position = 0
        with contextlib.suppress(matching.error):
            for match in self._matching.compile(source).finditer(value):
                # Only an empty value has an empty match.
                if value and not match[0]:
                    continue
                kept.append(value[position : match.start()])
                matched.append(match[0])
                position = match.end()
                if not every:
                    break
        kept.append(value[position:])
        return kept, matched

    @staticmethod
    def _trim(value: str, operator: str, pattern: str) -> str:
        """``value`` without the prefix (``#``, ``##``) or the suffix (``%``,
        ``%%``) that matches ``pattern``, the shortest or the longest."""
        cuts = range(len(value) + 1)
        if operator[0] == "#":
            # Prefix: the shortest match is the first cut that matches.
            for cut in cuts if operator == "#" else reversed(cuts):
                if fnmatch.fnmatchcase(value[:cut], pattern):
                    return value[cut:]
            return value
        for cut in reversed(cuts) if operator == "%" else cuts:
            if fnmatch.fnmatchcase(value[cut:], pattern):
                return value[:cut]
        return value

    def _special_param(self, node: Tree[Token]) -> str | None:
        """Expand a special parameter ($?, $@, $#, ...) to its string value, or
        None for an ordinary ``$name`` reference the caller should look up.

        ``$?`` is the last exit status and ``$$`` the shell's process ID.
        ``$@`` / ``$#`` / ``$*`` resolve to the positional parameters the shell
        sets while running a function or script; with none set, ``$@`` /
        ``$*`` are empty and ``$#`` is 0. Other specials are kept verbatim.
        """
        _, special = self._var_name(node)
        if special is None:
            return None
        if special == "?":
            return self.context.get_status()
        if special == "$":
            return self.context.get_pid()
        if special in ("@", "#", "*"):
            value = self.context.get_variable(special)
            if value is None:
                return "0" if special == "#" else ""
            return value
        if node.data == "dollar_brace":
            return "${" + self._leaf_value(node) + "}"
        return self._leaf_value(node)

    def _leaf_value(self, node: Tree[Token]) -> str:
        """Return the string value of a node's single leaf token."""
        token = node.children[0]
        assert isinstance(token, Token)
        return str(token)

    def _var_name(self, node: Tree[Token]) -> tuple[str, str | None]:
        """Return (name, special) for a dollar_var/dollar_brace node."""
        if node.data == "dollar_brace":
            name = self._leaf_value(node)
            return name, name if name in _SPECIAL_PARAMS else None
        tok = node.children[0]
        assert isinstance(tok, Token)
        text = str(tok)
        if tok.type == "DOLLAR_SPECIAL":
            return text, text[1:]
        return text[1:], None  # DOLLAR_NAME: strip leading $

    # -- source slicing for substitution / subshells ------------------------

    def _subshell_statements(self, line: str, subshell: Tree[Token]) -> list[Statement]:
        """Parse the ``body`` tree of a ``(...)`` group into statements."""
        for child in subshell.children:
            if isinstance(child, Tree) and child.data == "body":
                return self._split_statements(line, child)
        return []

    def _group_source(self, line: str, node: Tree[Token]) -> str:
        """Raw source of the inner ``start`` tree of a ``$(...)`` or ``(...)``."""
        for child in node.children:
            if isinstance(child, Tree) and child.data == "start":
                if child.meta.empty:
                    return ""
                return self._slice(line, child.meta.start_pos, child.meta.end_pos)
        return ""

    def _backtick_source(self, line: str, node: Tree[Token]) -> str:
        if node.meta.empty:
            return ""
        # Drop the surrounding backtick delimiters from the matched span.
        return self._slice(line, node.meta.start_pos + 1, node.meta.end_pos - 1)

    def _error_token(self, line: str, subshell: Tree[Token]) -> str:
        """Reconstruct bash's reported token for a misplaced ``(``.

        bash points at the ``(`` together with the run of non-space characters
        that follow it, e.g. ``(echo`` for ``( echo middle )`` written as
        ``(echo middle)``.
        """
        start = subshell.meta.start_pos
        end = start + 1
        while end < len(line) and not line[end].isspace() and line[end] != ")":
            end += 1
        return line[start:end]
