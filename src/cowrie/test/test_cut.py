# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import tempfile
import unittest

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellCutCommandTests(unittest.TestCase):
    """Test for cowrie/commands/cut.py."""

    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def test_cut_single_field_tab_delimiter(self) -> None:
        """cut -f1 on tab-delimited input selects the first field."""
        self.proto.lineReceived(b"echo 'one\ttwo\tthree' | cut -f1\n")
        self.assertEqual(self.tr.value(), b"one\n" + PROMPT)

    def test_cut_second_field_tab_delimiter(self) -> None:
        """cut -f2 on tab-delimited input selects the second field."""
        self.proto.lineReceived(b"echo 'one\ttwo\tthree' | cut -f2\n")
        self.assertEqual(self.tr.value(), b"two\n" + PROMPT)

    def test_cut_custom_delimiter(self) -> None:
        """cut -d: -f2 uses colon as delimiter."""
        self.proto.lineReceived(b"echo 'a:b:c' | cut -d: -f2\n")
        self.assertEqual(self.tr.value(), b"b\n" + PROMPT)

    def test_cut_multiple_fields(self) -> None:
        """cut -d, -f1,3 selects fields 1 and 3."""
        self.proto.lineReceived(b"echo 'a,b,c,d' | cut -d, -f1,3\n")
        self.assertEqual(self.tr.value(), b"a,c\n" + PROMPT)

    def test_cut_field_range(self) -> None:
        """cut -d, -f2-4 selects fields 2 through 4."""
        self.proto.lineReceived(b"echo 'a,b,c,d,e' | cut -d, -f2-4\n")
        self.assertEqual(self.tr.value(), b"b,c,d\n" + PROMPT)

    def test_cut_open_end_range(self) -> None:
        """cut -d, -f3- selects field 3 to end."""
        self.proto.lineReceived(b"echo 'a,b,c,d,e' | cut -d, -f3-\n")
        self.assertEqual(self.tr.value(), b"c,d,e\n" + PROMPT)

    def test_cut_open_start_range(self) -> None:
        """cut -d, -f-2 selects fields 1 through 2."""
        self.proto.lineReceived(b"echo 'a,b,c,d' | cut -d, -f-2\n")
        self.assertEqual(self.tr.value(), b"a,b\n" + PROMPT)

    def test_cut_multiline_input(self) -> None:
        """cut processes each line independently."""
        self.proto.lineReceived(b"printf 'a:b:c\nd:e:f\n' | cut -d: -f2\n")
        self.assertEqual(self.tr.value(), b"b\ne\n" + PROMPT)

    def test_cut_no_delimiter_in_line(self) -> None:
        """Lines without the delimiter are printed unchanged (default behavior)."""
        self.proto.lineReceived(b"echo 'nodels' | cut -d: -f2\n")
        self.assertEqual(self.tr.value(), b"nodels\n" + PROMPT)

    def test_cut_no_delimiter_with_s_flag(self) -> None:
        """With -s, lines without the delimiter are suppressed."""
        self.proto.lineReceived(b"echo 'nodels' | cut -d: -f2 -s\n")
        self.assertEqual(self.tr.value(), PROMPT)

    def test_cut_field_out_of_range(self) -> None:
        """Requesting a field beyond available fields outputs empty."""
        self.proto.lineReceived(b"echo 'a,b' | cut -d, -f5\n")
        self.assertEqual(self.tr.value(), b"\n" + PROMPT)

    def test_cut_character_range(self) -> None:
        """cut -c selects characters, not delimiter-separated fields."""
        self.proto.lineReceived(b"echo abcdef | cut -c2-4\n")
        self.assertEqual(self.tr.value(), b"bcd\n" + PROMPT)

    def test_cut_character_list_and_open_range(self) -> None:
        """cut -c takes the same LIST syntax as -f."""
        self.proto.lineReceived(b"echo abcdef | cut -c 1,3,5-\n")
        self.assertEqual(self.tr.value(), b"acef\n" + PROMPT)

    def test_cut_bytes(self) -> None:
        """cut -b selects bytes; on ASCII input these are the characters."""
        self.proto.lineReceived(b"echo abcdef | cut -b1,3\n")
        self.assertEqual(self.tr.value(), b"ac\n" + PROMPT)

    def test_cut_characters_ignore_the_delimiter(self) -> None:
        """A tab in the line is one more character to cut -c."""
        self.proto.lineReceived(b"echo 'ab\tcd' | cut -c1-3\n")
        self.assertEqual(self.tr.value(), b"ab\t\n" + PROMPT)

    def test_cut_characters_long_option(self) -> None:
        """--characters=LIST is the long form of -c."""
        self.proto.lineReceived(b"echo abcdef | cut --characters=-2\n")
        self.assertEqual(self.tr.value(), b"ab\n" + PROMPT)

    def test_cut_character_of_each_line(self) -> None:
        """Lines shorter than the range yield what they have."""
        self.proto.lineReceived(b"printf 'abc\\nd\\n' | cut -c2-\n")
        self.assertEqual(self.tr.value(), b"bc\n\n" + PROMPT)

    def test_cut_characters_come_out_in_input_order(self) -> None:
        """The order of the LIST does not reorder the output."""
        self.proto.lineReceived(b"echo abcdef | cut -c5,3,1\n")
        self.assertEqual(self.tr.value(), b"ace\n" + PROMPT)

    def test_cut_overlapping_character_ranges_select_once(self) -> None:
        """A character named by two ranges is written once."""
        self.proto.lineReceived(b"echo abcdef | cut -c1-3,2-5\n")
        self.assertEqual(self.tr.value(), b"abcde\n" + PROMPT)

    def test_cut_repeated_open_range_selects_once(self) -> None:
        """Repeating a range does not repeat the line."""
        self.proto.lineReceived(b"echo abcdef | cut -c2-,1-,1-,1\n")
        self.assertEqual(self.tr.value(), b"abcdef\n" + PROMPT)

    def test_cut_fields_come_out_in_input_order(self) -> None:
        """Fields are written once each, in the order of the line."""
        self.proto.lineReceived(b"echo a,b,c,d | cut -d, -f4,1-2,2\n")
        self.assertEqual(self.tr.value(), b"a,b,d\n" + PROMPT)

    def test_cut_character_zero_is_refused(self) -> None:
        """Positions count from 1; 0 is an error, alone or opening a range."""
        for cmd in (b"cut -c0", b"cut -b0-2"):
            self.tr.clear()
            self.proto.lineReceived(b"echo abcdef | " + cmd + b"; echo $?\n")
            self.assertEqual(
                self.tr.value(),
                b"cut: byte/character positions are numbered from 1\n"
                b"Try 'cut --help' for more information.\n1\n" + PROMPT,
            )

    def test_cut_field_zero_is_refused(self) -> None:
        """Fields count from 1; -f0- does not select from the end."""
        self.proto.lineReceived(b"echo a,b,c | cut -d, -f0-; echo $?\n")
        self.assertEqual(
            self.tr.value(),
            b"cut: fields are numbered from 1\n"
            b"Try 'cut --help' for more information.\n1\n" + PROMPT,
        )

    def test_cut_decreasing_range_is_refused(self) -> None:
        """A range that ends before it starts is an error."""
        for cmd in (b"cut -c4-2", b"cut -c-0", b"cut -d, -f3-1"):
            self.tr.clear()
            self.proto.lineReceived(b"echo abcdef | " + cmd + b"; echo $?\n")
            self.assertEqual(
                self.tr.value(),
                b"cut: invalid decreasing range\n"
                b"Try 'cut --help' for more information.\n1\n" + PROMPT,
            )

    def test_cut_malformed_list_errors(self) -> None:
        """Each kind of bad LIST gets the message GNU cut prints for it."""
        for cmd, message in (
            (b"cut -cx", b"invalid byte/character position 'x'"),
            (b"cut -b1-a", b"invalid byte/character position 'a'"),
            (b"cut -c+2", b"invalid byte/character position '+2'"),
            (b"cut -fx", b"invalid field value 'x'"),
            (b"cut -f1.5", b"invalid field value '.5'"),
            (b"cut -c1,,3", b"byte/character positions are numbered from 1"),
            (b"cut -f ''", b"fields are numbered from 1"),
            (b"cut -c1-2-3", b"invalid byte or character range"),
            (b"cut -f--2", b"invalid field range"),
            (b"cut -c-", b"invalid range with no endpoint: -"),
            (b"cut -c' 2'", b"byte/character positions are numbered from 1"),
        ):
            self.tr.clear()
            self.proto.lineReceived(b"echo abcdef | " + cmd + b"; echo $?\n")
            self.assertEqual(
                self.tr.value(),
                b"cut: "
                + message
                + b"\nTry 'cut --help' for more information.\n1\n"
                + PROMPT,
                cmd,
            )

    def test_cut_blank_separates_list_items(self) -> None:
        """A blank in the LIST separates items as a comma does."""
        self.proto.lineReceived(b"echo abcdef | cut -c '1 3'\n")
        self.assertEqual(self.tr.value(), b"ac\n" + PROMPT)

    def test_cut_bytes_split_a_multibyte_character(self) -> None:
        """-b and -c count bytes: a two-byte character can be cut in half."""
        for opt in (b"-b", b"-c"):
            self.tr.clear()
            self.proto.lineReceived(
                b"printf 'h\\xc3\\xa9llo\\n' | cut " + opt + b"3-\n"
            )
            self.assertEqual(self.tr.value(), b"\xa9llo\n" + PROMPT, opt)

    def test_cut_bytes_keep_bytes_that_are_not_utf8(self) -> None:
        """Bytes that are not valid UTF-8 pass through unchanged."""
        self.proto.lineReceived(b"printf 'a\\xffb\\xfec\\n' | cut -c2-4\n")
        self.assertEqual(self.tr.value(), b"\xffb\xfe\n" + PROMPT)

    def test_cut_delimiter_with_characters_is_refused(self) -> None:
        """-d only has a meaning with -f."""
        self.proto.lineReceived(b"echo abcdef | cut -d, -c2; echo $?\n")
        self.assertEqual(
            self.tr.value(),
            b"cut: an input delimiter may be specified only"
            b" when operating on fields\n"
            b"Try 'cut --help' for more information.\n1\n" + PROMPT,
        )

    def test_cut_only_delimited_with_characters_is_refused(self) -> None:
        """-s only has a meaning with -f."""
        self.proto.lineReceived(b"echo abcdef | cut -b2 -s; echo $?\n")
        self.assertEqual(
            self.tr.value(),
            b"cut: suppressing non-delimited lines makes sense\n"
            b"\tonly when operating on fields\n"
            b"Try 'cut --help' for more information.\n1\n" + PROMPT,
        )

    def test_cut_empty_delimiter(self) -> None:
        """An empty delimiter is the NUL byte: this line has none, so it is kept."""
        self.proto.lineReceived(b"echo a,b,c | cut -d '' -f1; echo $?\n")
        self.assertEqual(self.tr.value(), b"a,b,c\n0\n" + PROMPT)

    def test_cut_delimiter_of_two_characters_is_refused(self) -> None:
        """The delimiter is one character."""
        self.proto.lineReceived(b"echo a,b,c | cut -d,, -f1; echo $?\n")
        self.assertEqual(
            self.tr.value(),
            b"cut: the delimiter must be a single character\n"
            b"Try 'cut --help' for more information.\n1\n" + PROMPT,
        )

    def test_cut_second_list_is_refused(self) -> None:
        """-b, -c and -f each give the list; only one may be given."""
        for line in (
            b"echo abcdef | cut -c1 -f1; echo $?\n",
            b"echo abcdef | cut -f1 -b1; echo $?\n",
            b"echo abcdef | cut -c1 -c2; echo $?\n",
        ):
            with self.subTest(line=line):
                self.tr.clear()
                self.proto.lineReceived(line)
                self.assertEqual(
                    self.tr.value(),
                    b"cut: only one list may be specified\n"
                    b"Try 'cut --help' for more information.\n1\n" + PROMPT,
                )

    def test_cut_options_are_checked_in_order(self) -> None:
        """cut stops at the first wrong option on the line, as GNU cut reads
        them one by one."""
        self.proto.lineReceived(b"echo a | cut -d,, -c1 -f1; echo $?\n")
        self.assertEqual(
            self.tr.value(),
            b"cut: the delimiter must be a single character\n"
            b"Try 'cut --help' for more information.\n1\n" + PROMPT,
        )

    def test_cut_only_delimited_long_option(self) -> None:
        """--only-delimited is the long form of -s."""
        self.proto.lineReceived(
            b"printf 'a:b\\nc\\n' | cut -d: -f2 --only-delimited; echo $?\n"
        )
        self.assertEqual(self.tr.value(), b"b\n0\n" + PROMPT)

    def test_cut_missing_field_spec(self) -> None:
        """cut without -f or -b or -c should produce an error."""
        self.proto.lineReceived(b"echo 'test' | cut -d,\n")
        self.assertIn(
            b"cut: you must specify a list of bytes, characters, or fields",
            self.tr.value(),
        )

    def test_cut_help(self) -> None:
        """cut --help shows usage information."""
        self.proto.lineReceived(b"cut --help\n")
        self.assertIn(b"Usage: cut", self.tr.value())

    def test_cut_no_input(self) -> None:
        """cut with no input and no file waits for stdin then exits on CTRL-D."""
        self.proto.lineReceived(b"cut -d, -f1\n")
        self.proto.handle_CTRL_D()
        self.assertEqual(self.tr.value(), PROMPT)

    def test_cut_dash_reads_stdin(self) -> None:
        """A single dash argument reads from piped stdin."""
        self.proto.lineReceived(b"printf 'a:b\\n' | cut -d: -f1 -\n")
        self.assertEqual(self.tr.value(), b"a\n" + PROMPT)

    def test_cut_file_and_dash_reads_both_in_order(self) -> None:
        """A dash after a file argument reads the file then piped stdin."""
        self.proto.lineReceived(b"printf 'file:yes\\n' > /tmp/cut-input\n")
        self.tr.clear()
        self.proto.lineReceived(
            b"printf 'pipe:yes\\n' | cut -d: -f1 /tmp/cut-input -\n"
        )
        self.assertEqual(self.tr.value(), b"file\npipe\n" + PROMPT)

    def test_cut_named_file_ignores_pipe(self) -> None:
        """Without a dash argument, a named file ignores piped stdin."""
        self.proto.lineReceived(b"printf 'file:yes\\n' > /tmp/cut-input\n")
        self.tr.clear()
        self.proto.lineReceived(b"printf 'pipe:yes\\n' | cut -d: -f1 /tmp/cut-input\n")
        self.assertEqual(self.tr.value(), b"file\n" + PROMPT)

    def test_cut_repeated_dash_reads_stdin_once(self) -> None:
        """Repeated dash operands consume piped stdin only once."""
        self.proto.lineReceived(b"printf 'file:yes\\n' > /tmp/cut-input\n")
        self.tr.clear()
        self.proto.lineReceived(
            b"printf 'pipe:yes\\n' | cut -d: -f1 - /tmp/cut-input -\n"
        )
        self.assertEqual(self.tr.value(), b"pipe\nfile\n" + PROMPT)
