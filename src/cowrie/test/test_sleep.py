# SPDX-FileCopyrightText: 2026 MobsLInep
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Tests for sleep. Which intervals are valid is what GNU coreutils 9.1 on
Debian 12 accepts.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any
from unittest.mock import patch

from cowrie.commands.sleep import Command_sleep
from cowrie.test.shell_session import ShellSessionTestCase

if TYPE_CHECKING:
    from collections.abc import Callable


class SleepTests(ShellSessionTestCase):
    def setUp(self) -> None:
        super().setUp()
        self.delays: list[float] = []

        def call_now(
            _command: Command_sleep, delay: float, func: Callable[..., Any], *args: Any
        ) -> None:
            self.delays.append(delay)
            func(*args)

        patcher = patch.object(Command_sleep, "callLater", call_now)
        patcher.start()
        self.addCleanup(patcher.stop)

    def check_sleeps(self, line: str, seconds: float) -> None:
        self.delays.clear()
        with self.subTest(line=line):
            self.assertEqual(self._run(f"{line}; echo $?"), b"0\n")
            self.assertEqual(len(self.delays), 1)
            self.assertAlmostEqual(self.delays[0], seconds)

    def test_whole_numbers(self) -> None:
        self.check_sleeps("sleep 5", 5)
        self.check_sleeps("sleep 5s", 5)

    def test_fractions(self) -> None:
        self.check_sleeps("sleep 0.5", 0.5)
        self.check_sleeps("sleep .5", 0.5)
        self.check_sleeps("sleep 5.", 5)
        self.check_sleeps("sleep 0.5s", 0.5)
        self.check_sleeps("sleep 1e-1", 0.1)

    def test_arguments_are_added_up(self) -> None:
        self.check_sleeps("sleep 0.5 1 .25", 1.75)

    def test_days_suffix(self) -> None:
        self.assertEqual(self._run("sleep 0.0001d; echo $?"), b"0\n")
        self.assertEqual(len(self.delays), 1)

    def test_leading_plus_and_infinity(self) -> None:
        self.check_sleeps("sleep +0.1", 0.1)
        for word in ("inf", "+inf", "Infinity", "INFd"):
            self.check_sleeps(f"sleep {word}", float("inf"))

    def test_invalid_intervals(self) -> None:
        for word in (
            "5S",
            "1x",
            "0.5.5",
            ".",
            "nan",
            "1_0",
            "1e",
            "0.1ss",
            "٠",
            "+",
            "++1",
            "infin",
        ):
            with self.subTest(word=word):
                self.assertEqual(
                    self._run(f"sleep {word}; echo $?").decode(),
                    f"sleep: invalid time interval ‘{word}’\n"
                    "Try 'sleep --help' for more information.\n1\n",
                )
        self.assertEqual(self.delays, [])
