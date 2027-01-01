# SPDX-FileCopyrightText: 2020-2024 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from cowrie.shell.matching import MatchBudget
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "


class ShellEchoCommandTests(unittest.TestCase):
    """Tests for cowrie/commands/awk.py."""

    proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
    tr = FakeTransport("", "31337")

    @classmethod
    def setUpClass(cls) -> None:
        cls.proto.makeConnection(cls.tr)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.proto.connectionLost()

    def setUp(self) -> None:
        self.tr.clear()

    def test_awk_command_001(self) -> None:
        self.proto.lineReceived(b"echo \"test test\" | awk '{ print $0 }'\n")
        self.assertEqual(self.tr.value(), b"test test\n" + PROMPT)

    def test_awk_command_002(self) -> None:
        self.proto.lineReceived(b"echo \"test\" | awk '{ print $1 }'\n")
        self.assertEqual(self.tr.value(), b"test\n" + PROMPT)

    def test_awk_command_003(self) -> None:
        self.proto.lineReceived(b"echo \"test test\" | awk '{ print $1 $2 }'\n")
        self.assertEqual(self.tr.value(), b"testtest\n" + PROMPT)

    def test_awk_command_004(self) -> None:
        self.proto.lineReceived(b"echo \"test test\" | awk '{ print $1,$2 }'\n")
        self.assertEqual(self.tr.value(), b"test test\n" + PROMPT)

    def run_line(self, line: bytes) -> bytes:
        self.tr.clear()
        self.proto.lineReceived(line)
        output: bytes = self.tr.value()
        self.assertTrue(output.endswith(PROMPT), output)
        return output[: -len(PROMPT)]

    def test_field_separator(self) -> None:
        self.assertEqual(self.run_line(b"echo a:b | awk -F: '{print $2}'"), b"b\n")
        self.assertEqual(self.run_line(b"echo a:b | awk -F : '{print $1}'"), b"a\n")

    def test_field_separator_regex(self) -> None:
        self.assertEqual(
            self.run_line(b"echo a,b:c | awk -F'[:,]' '{print $3}'"), b"c\n"
        )

    def test_pattern_with_space_keeps_field_whitespace(self) -> None:
        self.assertEqual(
            self.run_line(
                b"printf 'Model name:   Xeon\\nx: y\\n' | "
                b"awk -F: '/Model name/ {print $2}'"
            ),
            b"   Xeon\n",
        )

    def test_pattern_matches_anywhere_in_the_line(self) -> None:
        self.assertEqual(
            self.run_line(b"printf 'foo bar\\n' | awk '/o b/ { print $2 }'"), b"bar\n"
        )

    def test_pattern_without_action_prints_the_line(self) -> None:
        self.assertEqual(self.run_line(b"printf 'foo\\nbar\\n' | awk '/ar/'"), b"bar\n")

    def test_print_comma_uses_output_separator(self) -> None:
        self.assertEqual(self.run_line(b"echo 'a  b' | awk '{print $1, $2}'"), b"a b\n")

    def test_print_concatenates_strings_and_fields(self) -> None:
        self.assertEqual(
            self.run_line(b"echo a:b:c | awk -F':' '{print $1\"-\"$3}'"), b"a-c\n"
        )

    def test_print_builtin_variables(self) -> None:
        self.assertEqual(self.run_line(b"echo a b c | awk '{print $NF}'"), b"c\n")
        self.assertEqual(self.run_line(b"echo a b c | awk '{print NF}'"), b"3\n")
        self.assertEqual(
            self.run_line(b"printf 'x\\ny\\n' | awk '{print NR\": \"$0}'"),
            b"1: x\n2: y\n",
        )

    def test_bare_print_prints_the_line_unchanged(self) -> None:
        self.assertEqual(self.run_line(b"echo 'a  b' | awk '{print}'"), b"a  b\n")

    def test_invalid_separator_regex_does_not_wedge(self) -> None:
        self.assertEqual(
            self.run_line(b"echo 'a[(b' | awk -F'[(' '{print $2}'"), b"b\n"
        )

    def test_program_from_file(self) -> None:
        self.run_line(b"echo '{print $2}' > /tmp/prog.awk")
        self.assertEqual(self.run_line(b"echo a b | awk -f /tmp/prog.awk"), b"b\n")

    def test_bad_escape_in_string_does_not_wedge(self) -> None:
        self.assertEqual(self.run_line(b"echo a | awk '{print \"x\\q\"}'"), b"xq\n")

    @mock.patch.object(MatchBudget, "seconds", 0.01)
    def test_backtracking_pattern_selects_nothing(self) -> None:
        """The line does match; awk skips it because the search ran out of
        time instead of blocking the reactor."""
        subject = b"a" * 22 + b"b"
        self.assertEqual(self.run_line(b"echo " + subject + b" | awk '/(a|a)*$/'"), b"")

    @mock.patch.object(MatchBudget, "seconds", 0.01)
    def test_backtracking_field_separator_leaves_one_field(self) -> None:
        subject = b"a" * 22 + b"b"
        self.assertEqual(
            self.run_line(b"echo " + subject + b" | awk -F '(a|a)*$' '{print NF}'"),
            b"1\n",
        )

    def test_comparison_patterns(self) -> None:
        """A comparison selects the records, as in mawk 1.3.4 and GNU Awk
        5.2.1 (Debian 12): two numbers compare as numbers, anything else as
        strings; a field that does not exist is the empty string."""
        self.run_line(b"echo 'Filesystem Size Used Avail Use% Mounted on' > /tmp/df")
        self.run_line(b"echo 'udev 2.0G 0 2.0G 0% /dev' >> /tmp/df")
        self.run_line(b"echo 'tmpfs 396M 512K 396M 1% /run' >> /tmp/df")
        cases = {
            b"FNR == 2 {print $2;}": b"2.0G\n",
            b"NR==1": b"Filesystem Size Used Avail Use% Mounted on\n",
            b"NR>1 {print $1}": b"udev\ntmpfs\n",
            b"NR!=2{print NR, $1}": b"1 Filesystem\n3 tmpfs\n",
            b"NF >= 7 {print NF}": b"7\n",
            b'$1 == "udev" {print $2}': b"2.0G\n",
            b'$1 != "udev" {print $1}': b"Filesystem\ntmpfs\n",
            b"$3 > 100 {print $1}": b"Filesystem\ntmpfs\n",
            b"$3 == 0 {print $1}": b"udev\n",
            b"$9 == 0 {print $1}": b"",
            b'$9 == "" {print $1}': b"Filesystem\nudev\ntmpfs\n",
            b"$2 < 3 {print $1}": b"udev\n",
            b'$NF == "/run" {print NR}': b"3\n",
            b"NR < 2.5 {print NR}": b"1\n2\n",
            b'NR == "2" {print $1}': b"udev\n",
            b"NR==2;NR==3{print $1}": b"udev 2.0G 0 2.0G 0% /dev\ntmpfs\n",
            b"NR >= 2 {print $1} NR == 3 {print $6}": b"udev\ntmpfs\n/run\n",
            b'FNR==1{print "first"} {print FNR}': b"first\n1\n2\n3\n",
        }
        for program, expected in cases.items():
            with self.subTest(program=program):
                self.assertEqual(
                    self.run_line(b"awk '" + program + b"' /tmp/df"), expected
                )

    def test_fnr_starts_again_with_each_file(self) -> None:
        self.run_line(b"echo a > /tmp/one; echo b >> /tmp/one")
        self.assertEqual(
            self.run_line(b"awk 'FNR == 2 {print FNR, NR, $1}' /tmp/one /tmp/one"),
            b"2 2 b\n2 4 b\n",
        )

    def test_comparison_on_a_pipe(self) -> None:
        # Seen on a sensor: a client asks for the size of the disk this way.
        self.assertEqual(
            self.run_line(
                b"printf 'Filesystem Size\\n/dev/vda1 40G\\n' | head -n 2 | "
                b"awk 'FNR == 2 {print $2;}'"
            ),
            b"40G\n",
        )

    def test_printf(self) -> None:
        self.run_line(b"printf 'a 2400.5 3.7x\\nb 7 65\\n' > /tmp/p")
        cases = {
            b'{printf "%s-%s\\n", $1, $3}': b"a-3.7x\nb-65\n",
            b'{printf "%.3f|%d|%05d\\n", $2, $3, $2}': b"2400.500|3|02400\n7.000|65|00007\n",
            b'{printf("%-3s|%3s|%x|%c%%\\n", $1, $1, 255, $3)}': b"a  |  a|ff|3%\n"
            b"b  |  b|ff|A%\n",
            b'{printf "%s;", $1 NR}': b"a1;b2;",
            b"{printf $1}": b"ab",
            b'{printf "%*d|", 4, $2; print NR}': b"2400|1\n   7|2\n",
            b'NR == 1 {printf "%s %s\\n", $1}': b"a \n",
        }
        for program, expected in cases.items():
            with self.subTest(program=program):
                self.assertEqual(
                    self.run_line(b"awk '" + program + b"' /tmp/p"), expected
                )

    def test_printf_width_is_bounded(self) -> None:
        output = self.run_line(b"echo 7 | awk '{printf \"%999999999d\", $1}'")
        self.assertEqual(len(output), 4096)
        output = self.run_line(
            b"printf '%1000s' | tr ' ' '\\n' | awk '{printf \"%4096d\", 1}' | wc -c"
        )
        self.assertEqual(output, b"1052672\n")

    def test_printf_of_the_clock_rate(self) -> None:
        # Seen on a sensor, in a line that describes the machine.
        self.assertRegex(
            self.run_line(
                b"cat /proc/cpuinfo | grep 'cpu MHz' | uniq | "
                b"awk -F: '{printf \" %.3f\\n\", $2}'"
            ),
            rb"^ \d+\.\d{3}\n$",
        )

    def test_awk_command_005(self) -> None:
        self.proto.lineReceived(b"echo \"test test\" | awk '{ print $1$2 }'\n")
        self.assertEqual(self.tr.value(), b"testtest\n" + PROMPT)
