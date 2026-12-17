# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the limit on the text one connection may produce by expansion.
# ABOUTME: Covers each kind of expansion, sharing across shells and channels, and the disconnect.

from __future__ import annotations

import os
import tempfile
import unittest
from unittest import mock

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.shell.server import ExpansionAllowance
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "

# x holds 100 characters; setting it up charges nothing, as it is literal.
SET_X = b"x=" + b"a" * 100


class ExpansionAllowanceTests(unittest.TestCase):
    def test_spent_once_charges_pass_the_limit(self) -> None:
        with mock.patch.object(ExpansionAllowance, "limit", 10):
            allowance = ExpansionAllowance()
            allowance.charge(10)
            self.assertFalse(allowance.spent())
            allowance.charge(1)
            self.assertTrue(allowance.spent())

    def test_zero_limit_never_runs_out(self) -> None:
        with mock.patch.object(ExpansionAllowance, "limit", 0):
            allowance = ExpansionAllowance()
            allowance.charge(1_000_000_000)
            self.assertFalse(allowance.spent())

    def test_default_limit_is_one_mebibyte(self) -> None:
        self.assertEqual(ExpansionAllowance.limit, 1048576)


@mock.patch.object(ExpansionAllowance, "limit", 1000)
class ShellExpansionLimitTests(unittest.TestCase):
    """A connection that expands more than 1000 characters is ended."""

    def setUp(self) -> None:
        self.server = FakeServer()
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(self.server))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.addCleanup(self.proto.connectionLost)
        patcher = mock.patch.object(
            self.proto, "end_process", wraps=self.proto.end_process
        )
        self.end_process = patcher.start()
        self.addCleanup(patcher.stop)
        self.proto.lineReceived(SET_X)
        self.tr.clear()

    def assert_ended(self, line: bytes) -> None:
        """``line`` ends the session before its last command, ``echo reached``."""
        self.proto.lineReceived(line + b"; echo reached")
        self.assertNotIn(b"reached", self.tr.value())
        self.end_process.assert_called_once_with(137)

    def test_expansion_within_the_allowance_works(self) -> None:
        self.proto.lineReceived(b"y=$x$x; echo ${#y}")
        self.assertEqual(self.tr.value(), b"200\n" + PROMPT)
        self.assertEqual(self.server.expansion.used, 203)
        self.end_process.assert_not_called()

    def test_literal_text_is_not_charged(self) -> None:
        self.proto.lineReceived(b"echo " + b"b" * 2000 + b" > /dev/null")
        self.assertEqual(self.server.expansion.used, 0)
        self.end_process.assert_not_called()

    def test_doubling_variable(self) -> None:
        self.assert_ended(b"x=$x$x; x=$x$x; x=$x$x; x=$x$x")

    def test_many_variables_filled_from_one(self) -> None:
        self.assert_ended(b"; ".join(b"v%d=$x" % i for i in range(11)))

    def test_charges_add_up_over_separate_lines(self) -> None:
        for _ in range(10):
            self.proto.lineReceived(b"y=$x")
        self.end_process.assert_not_called()
        self.assert_ended(b"y=$x")

    def test_arguments(self) -> None:
        self.assert_ended(b"echo" + b" $x" * 11 + b" > /dev/null")

    def test_double_quotes(self) -> None:
        self.assert_ended(b'y="' + b"$x" * 11 + b'"')

    def test_quoted_positional_parameters(self) -> None:
        self.assert_ended(b'f() { y="' + b"$@" * 11 + b'"; }; f $x')

    def test_parameter_operator(self) -> None:
        self.assert_ended(b"y=" + b"${x%b}" * 11)

    def test_here_document(self) -> None:
        self.proto.lineReceived(b"cat <<EOF > /dev/null; echo reached")
        self.proto.lineReceived(b"$x" * 11)
        self.proto.lineReceived(b"EOF")
        self.assertNotIn(b"reached", self.tr.value())
        self.end_process.assert_called_once_with(137)

    def test_for_loop_word_list(self) -> None:
        self.assert_ended(b"for i in" + b" $x" * 11 + b"; do :; done")

    def test_command_substitution_result(self) -> None:
        self.assert_ended(b"y=$(printf '%0*d' 1100 1)")

    def test_expansions_inside_a_command_substitution(self) -> None:
        self.assert_ended(b"y=$(" + b"echo $x; " * 11 + b")")

    def test_printf_into_a_variable(self) -> None:
        self.proto.lineReceived(b"printf -v y '%0*d' 1100 1")
        self.end_process.assert_not_called()
        self.assert_ended(b"echo next")

    def test_no_output_after_the_limit(self) -> None:
        self.proto.lineReceived(b"y=" + b"$x" * 11 + b"; echo reached")
        self.assertEqual(self.tr.value(), b"")

    def test_channels_of_one_connection_share_the_allowance(self) -> None:
        self.proto.lineReceived(b"y=" + b"$x" * 9)
        second = HoneyPotInteractiveProtocol(FakeAvatar(self.server))
        transport = FakeTransport("", "31337")
        second.makeConnection(transport)
        self.addCleanup(second.connectionLost)
        transport.clear()
        with mock.patch.object(
            second, "end_process", wraps=second.end_process
        ) as end_process:
            second.lineReceived(SET_X + b"; y=$x$x; echo reached")
        self.assertNotIn(b"reached", transport.value())
        end_process.assert_called_once_with(137)

    def test_zero_limit_means_no_limit(self) -> None:
        with mock.patch.object(ExpansionAllowance, "limit", 0):
            self.proto.lineReceived(b"y=" + b"$x" * 50 + b"; echo ${#y}")
        self.assertEqual(self.tr.value(), b"5000\n" + PROMPT)
        self.end_process.assert_not_called()


if __name__ == "__main__":
    unittest.main()
