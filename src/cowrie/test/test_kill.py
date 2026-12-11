# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import tempfile
import unittest
from typing import Any

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = "root@unitTest:~# "
USAGE_LINE = "Usage:"
COUNT_NGINX = "pgrep -c nginx"

PROCESSES: list[dict[str, Any]] = [
    {"PID": 1, "USER": "root", "TTY": "?", "STAT": "Ss", "START": "Jul22", "TIME": 0.48, "COMMAND": "/lib/systemd/systemd --system --deserialize 20"},
    {"PID": 2, "USER": "root", "TTY": "?", "STAT": "S<", "START": "Jul22", "TIME": 0.0, "COMMAND": "[kthreadd]"},
    {"PID": 448, "USER": "root", "TTY": "?", "STAT": "Ss", "START": "Jul22", "TIME": 0.01, "COMMAND": "/usr/sbin/sshd -D"},
    {"PID": 501, "USER": "www-data", "TTY": "?", "STAT": "S", "START": "Jul23", "TIME": 2.05, "COMMAND": "nginx: worker process"},
    {"PID": 502, "USER": "www-data", "TTY": "?", "STAT": "S", "START": "Jul23", "TIME": 2.05, "COMMAND": "nginx: worker process"},
    {"PID": 610, "USER": "root", "TTY": "?", "STAT": "S", "START": "Jul23", "TIME": 0.0, "COMMAND": "/usr/sbin/cron -f"},
    {"PID": 733, "USER": "root", "TTY": "?", "STAT": "S", "START": "Jul23", "TIME": 0.0, "COMMAND": "/tmp/.x/miner --pool 192.0.2.1"},
]  # fmt: skip


class KillTests(unittest.TestCase):
    """kill, pkill, pgrep, killall and pidof work on the process list ps
    prints and answer as bash 5.2, procps-ng 4.0.2, psmisc 23.6 and
    sysvinit-utils of Debian 12 do."""

    def setUp(self) -> None:
        server = FakeServer()
        server.process = [dict(row) for row in PROCESSES]
        self.server = server
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(server))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: str) -> list[str]:
        self.tr.clear()
        self.proto.lineReceived(line.encode())
        output = str(self.tr.value().decode())
        self.assertTrue(output.endswith(PROMPT))
        return output[: -len(PROMPT)].splitlines()

    def listed(self) -> list[int]:
        return [int(row["PID"]) for row in self.server.process or []]

    # -- kill, the builtin ------------------------------------------------------

    def test_kill_takes_a_process_off_the_list(self) -> None:
        self.assertEqual(self.run_line("kill -9 733; echo $?"), ["0"])
        self.assertNotIn(733, self.listed())
        self.assertEqual(self.run_line("ps -e | grep -c miner"), ["0"])
        self.assertEqual(
            self.run_line("kill -9 733; echo $?"),
            ["-bash: kill: (733) - No such process", "1"],
        )

    def test_kill_forms_of_a_signal(self) -> None:
        for line, pid in (
            ("kill 610", 610),
            ("kill -KILL 501", 501),
            ("kill -s TERM 502", 502),
            ("kill -n 9 733", 733),
        ):
            self.assertEqual(self.run_line(f"{line}; echo $?"), ["0"])
            self.assertNotIn(pid, self.listed())

    def test_kill_0_only_asks(self) -> None:
        self.assertEqual(self.run_line("kill -0 733; echo $?"), ["0"])
        self.assertIn(733, self.listed())
        self.assertEqual(
            self.run_line("kill -0 99999; echo $?"),
            ["-bash: kill: (99999) - No such process", "1"],
        )

    def test_kill_leaves_the_machine_and_the_session(self) -> None:
        before = self.run_line("ps -e")
        self.assertEqual(self.run_line("kill -9 1 2 $$ $PPID; echo $?"), ["0"])
        self.assertEqual(
            [line.split()[0] for line in self.run_line("ps -e")][:-1],
            [line.split()[0] for line in before][:-1],
        )

    def test_kill_one_of_several(self) -> None:
        self.assertEqual(
            self.run_line("kill -15 abc 99999 733; echo $?"),
            [
                "-bash: kill: abc: arguments must be process or job IDs",
                "-bash: kill: (99999) - No such process",
                "0",
            ],
        )
        self.assertNotIn(733, self.listed())

    def test_kill_a_process_that_only_proc_knows(self) -> None:
        self.assertEqual(self.run_line("mkdir /proc/1234"), [])
        self.assertEqual(self.run_line("kill -9 1234; echo $?"), ["0"])

    def test_kill_errors(self) -> None:
        usage = (
            "kill: usage: kill [-s sigspec | -n signum | -sigspec] pid | "
            "jobspec ... or kill -l [sigspec]"
        )
        self.assertEqual(self.run_line("kill; echo $?"), [usage, "2"])
        self.assertEqual(self.run_line("kill -9; echo $?"), [usage, "2"])
        self.assertEqual(
            self.run_line("kill -FOO 1; echo $?"),
            ["-bash: kill: FOO: invalid signal specification", "1"],
        )
        self.assertEqual(
            self.run_line("kill %1; echo $?"), ["-bash: kill: %1: no such job", "1"]
        )
        self.assertEqual(
            self.run_line("kill -s; echo $?"),
            ["-bash: kill: -s: option requires an argument", "1"],
        )

    def test_numbers_int_does_not_take(self) -> None:
        """A digit outside ASCII and a number of 5000 digits are no process
        ID and no signal; the commands complain and the shell goes on."""
        self.run_line("touch /usr/bin/killall; chmod +x /usr/bin/killall")
        for number in ("²", "1" * 5000):
            for line, answer, status in (
                (f"kill {number}", f"-bash: kill: {number}: arguments must be process or job IDs", "1"),
                (f"kill -{number} 1", f"-bash: kill: {number}: invalid signal specification", "1"),
                (f"kill -s {number} 1", f"-bash: kill: {number}: invalid signal specification", "1"),
                (f"kill -n {number} 1", f"-bash: kill: {number}: invalid signal specification", "1"),
                (f"kill -l {number}", f"-bash: kill: {number}: invalid signal specification", "1"),
                (f"/bin/kill {number}", f"/bin/kill: failed to parse argument: '{number}'", "1"),
                (f"/bin/kill -{number} 1", f"/bin/kill: invalid argument {number[0]}", "1"),
                (f"/bin/kill -l {number}", f"/bin/kill: unknown signal name {number}", "1"),
                (f"pkill -{number} cron", f"pkill: invalid option -- '{number[0]}'", "2"),
                (f"killall -{number} cron", f"{number}: unknown signal; killall -l lists signals.", "1"),
            ):  # fmt: skip
                lines = self.run_line(f"{line}; echo $?")
                self.assertEqual([lines[0], lines[-1]], [answer, status])
            status = self.run_line(f"pgrep -P {number} cron; echo $?")[-1]
            self.assertIn(status, ("0", "1", "2"))
        self.assertEqual(self.listed(), [row["PID"] for row in PROCESSES])

    def test_kill_lists_signals(self) -> None:
        lines = self.run_line("kill -l")
        self.assertEqual(
            lines[0], " 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 4) SIGILL\t 5) SIGTRAP"
        )
        self.assertEqual(
            lines[6],
            "31) SIGSYS\t34) SIGRTMIN\t35) SIGRTMIN+1\t36) SIGRTMIN+2\t37) SIGRTMIN+3",
        )
        self.assertEqual(lines[12], "63) SIGRTMAX-1\t64) SIGRTMAX\t")
        self.assertEqual(self.run_line("kill -l 15 9"), ["TERM", "KILL"])
        self.assertEqual(self.run_line("kill -l TERM SIGKILL"), ["15", "9"])
        self.assertEqual(
            self.run_line("kill -l 99; echo $?"),
            ["-bash: kill: 99: invalid signal specification", "1"],
        )

    def test_kill_options_end_with_two_dashes(self) -> None:
        self.assertEqual(self.run_line("kill -- 733; echo $?"), ["0"])
        self.assertEqual(self.run_line("kill -9 -- 610; echo $?"), ["0"])
        self.assertEqual(self.listed(), [1, 2, 448, 501, 502])
        self.assertEqual(
            self.run_line("kill -n KILL 501; echo $?"),
            ["-bash: kill: KILL: invalid signal specification", "1"],
        )

    # -- kill, the program ------------------------------------------------------

    def test_program_kill(self) -> None:
        self.assertEqual(self.run_line("/bin/kill -9 733; echo $?"), ["0"])
        self.assertNotIn(733, self.listed())
        self.assertEqual(
            self.run_line("/bin/kill -KILL 99999 99998; echo $?"),
            [
                "/bin/kill: (99999): No such process",
                "/bin/kill: (99998): No such process",
                "1",
            ],
        )
        self.assertEqual(
            self.run_line("/bin/kill abc; echo $?"),
            ["/bin/kill: failed to parse argument: 'abc'", "1"],
        )
        self.assertEqual(self.run_line("/bin/kill -l 9"), ["KILL"])
        self.assertEqual(self.run_line("/bin/kill -l KILL"), ["9"])
        self.assertEqual(self.run_line("/bin/kill -V"), ["kill from procps-ng 4.0.2"])
        lines = self.run_line("/bin/kill -l")
        self.assertEqual(
            lines[0],
            "HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT",
        )
        lines = self.run_line("/bin/kill; echo $?")
        self.assertEqual(lines[:3], ["", USAGE_LINE, " kill [options] <pid> [...]"])
        self.assertEqual(lines[-1], "1")
        lines = self.run_line("/bin/kill -FOO 1")
        self.assertEqual(lines[:3], ["/bin/kill: invalid argument F", "", USAGE_LINE])

    def test_program_kill_options(self) -> None:
        self.assertEqual(self.run_line("/bin/kill -s KILL -- 502; echo $?"), ["0"])
        self.assertEqual(self.run_line("/bin/kill -q 1 501; echo $?"), ["0"])
        self.assertEqual(self.listed(), [1, 2, 448, 610, 733])
        lines = self.run_line("/bin/kill -s FOO 733; echo $?")
        self.assertEqual(
            [lines[0], lines[2], lines[-1]],
            ["/bin/kill: unknown signal FOO", USAGE_LINE, "1"],
        )
        self.assertEqual(self.run_line("/bin/kill -h")[1], USAGE_LINE)
        self.assertEqual(self.run_line("/bin/kill -L")[0][:18], " 1 HUP      2 INT ")
        self.assertEqual(self.run_line("/bin/kill --list=9"), ["KILL"])
        self.assertEqual(
            self.run_line("/bin/kill -l FOO; echo $?"),
            ["/bin/kill: unknown signal name FOO", "1"],
        )

    # -- pgrep and pkill --------------------------------------------------------

    def test_pgrep(self) -> None:
        self.assertEqual(self.run_line("pgrep nginx"), ["501", "502"])
        self.assertEqual(self.run_line("pgrep -l cron"), ["610 cron"])
        self.assertEqual(self.run_line("pgrep -a cron"), ["610 /usr/sbin/cron -f"])
        self.assertEqual(self.run_line(COUNT_NGINX), ["2"])
        self.assertEqual(self.run_line("pgrep -d, nginx"), ["501,502"])
        self.assertEqual(self.run_line("pgrep -n nginx"), ["502"])
        self.assertEqual(self.run_line("pgrep -o nginx"), ["501"])
        self.assertEqual(self.run_line("pgrep -u www-data -c ."), ["2"])
        self.assertEqual(self.run_line("pgrep -f 'pool 192'"), ["733"])
        self.assertEqual(self.run_line("pgrep 'pool 192'; echo $?"), ["1"])
        self.assertEqual(self.run_line("pgrep -x min; echo $?"), ["1"])
        self.assertEqual(self.run_line("pgrep min"), ["733"])
        self.assertEqual(self.run_line("pgrep -i MINER"), ["733"])
        self.assertEqual(self.run_line("pgrep -c nosuch; echo $?"), ["0", "1"])

    def test_pgrep_does_not_find_itself(self) -> None:
        self.assertEqual(self.run_line("pgrep -f pgrep; echo $?"), ["1"])

    def test_pgrep_errors(self) -> None:
        hint = "Try `pgrep --help' for more information."
        self.assertEqual(
            self.run_line("pgrep; echo $?"),
            ["pgrep: no matching criteria specified", hint, "2"],
        )
        self.assertEqual(
            self.run_line("pgrep a b; echo $?"),
            ["pgrep: only one pattern can be provided", hint, "2"],
        )
        self.assertEqual(
            self.run_line("pgrep -u nosuchuser sh; echo $?"),
            ["pgrep: invalid user name: nosuchuser", "2"],
        )
        lines = self.run_line("pgrep -z; echo $?")
        self.assertEqual(
            lines[:4],
            [
                "pgrep: invalid option -- 'z'",
                "",
                USAGE_LINE,
                " pgrep [options] <pattern>",
            ],
        )
        self.assertEqual(lines[-1], "2")
        self.assertEqual(self.run_line("pgrep -V"), ["pgrep from procps-ng 4.0.2"])
        self.assertEqual(self.run_line("pgrep '(' 2>/dev/null; echo $?"), ["2"])

    def test_pgrep_long_options(self) -> None:
        self.assertEqual(self.run_line("pgrep -- cron"), ["610"])
        self.assertEqual(self.run_line("pgrep --full --delimiter=, nginx"), ["501,502"])
        self.assertEqual(self.run_line("pgrep --delimiter : nginx"), ["501:502"])
        self.assertEqual(self.run_line("pgrep --uid www-data"), ["501", "502"])
        self.assertEqual(self.run_line("pgrep --help")[1], USAGE_LINE)
        lines = self.run_line("pgrep --bogus; echo $?")
        self.assertEqual(
            [lines[0], lines[-1]], ["pgrep: unrecognized option '--bogus'", "2"]
        )
        self.assertEqual(self.run_line("pkill --signal KILL cron; echo $?"), ["0"])
        self.assertNotIn(610, self.listed())
        self.assertEqual(
            self.run_line("pkill --signal FOO cron; echo $?"),
            ["pkill: unknown signal", "Try `pkill --help' for more information.", "1"],
        )

    def test_pkill(self) -> None:
        self.assertEqual(self.run_line("pkill -9 nginx; echo $?"), ["0"])
        self.assertEqual(self.run_line(COUNT_NGINX), ["0"])
        self.assertEqual(self.run_line("pkill -9 nginx; echo $?"), ["1"])
        self.assertEqual(self.run_line("pkill -9 -f /tmp/.x/miner; echo $?"), ["0"])
        self.assertNotIn(733, self.listed())
        self.assertEqual(self.run_line("pkill -e cron"), ["cron killed (pid 610)"])
        self.assertEqual(self.listed(), [1, 2, 448])

    def test_pkill_signal_zero(self) -> None:
        # Signal 0 only checks whether a process exists; it ends none.
        before = self.listed()
        self.assertEqual(self.run_line("pkill -0 nginx; echo $?"), ["0"])
        self.assertEqual(self.listed(), before)

    def test_pkill_errors(self) -> None:
        hint = "Try `pkill --help' for more information."
        self.assertEqual(
            self.run_line("pkill; echo $?"),
            ["pkill: no matching criteria specified", hint, "2"],
        )
        self.assertEqual(
            self.run_line("pkill -FOO sleep; echo $?"),
            ["pkill: pidfile not valid", hint, "1"],
        )
        lines = self.run_line("pkill -z")
        self.assertEqual(lines[:3], ["pkill: invalid option -- 'z'", "", USAGE_LINE])

    def test_pkill_leaves_the_session(self) -> None:
        self.assertEqual(self.run_line("pkill -9 bash; echo $?"), ["0"])
        self.assertEqual(len(self.run_line("pgrep -x bash")), 1)

    # -- killall and pidof ------------------------------------------------------

    def test_killall(self) -> None:
        # The file system of the tests holds no killall.
        self.run_line("touch /usr/bin/killall; chmod +x /usr/bin/killall")
        self.assertEqual(self.run_line("killall -9 nginx; echo $?"), ["0"])
        self.assertEqual(self.run_line(COUNT_NGINX), ["0"])
        self.assertEqual(
            self.run_line("killall -9 nosuch1 nosuch2; echo $?"),
            ["nosuch1: no process found", "nosuch2: no process found", "1"],
        )
        self.assertEqual(self.run_line("killall -q nosuch; echo $?"), ["1"])
        self.assertEqual(self.run_line("killall min; echo $?")[-1], "1")
        self.assertEqual(self.run_line("killall -s KILL miner cron; echo $?"), ["0"])
        self.assertEqual(self.listed(), [1, 2, 448])
        self.assertEqual(
            self.run_line("killall -FOO sleep; echo $?"),
            ["FOO: unknown signal; killall -l lists signals.", "1"],
        )
        lines = self.run_line("killall; echo $?")
        self.assertEqual(lines[0], "Usage: killall [OPTION]... [--] NAME...")
        self.assertEqual(lines[-1], "1")

    def test_killall_options(self) -> None:
        self.run_line("touch /usr/bin/killall; chmod +x /usr/bin/killall")
        self.assertEqual(self.run_line("killall -l")[0][:12], "HUP INT QUIT")
        self.assertEqual(self.run_line("killall -V")[0], "killall (PSmisc) 23.6")
        self.assertEqual(
            self.run_line("killall -u root nginx; echo $?"),
            ["nginx: no process found", "1"],
        )
        self.assertEqual(
            self.run_line("killall -r '('; echo $?"),
            ["killall: Bad regular expression: (", "1"],
        )
        lines = self.run_line("killall --bogus; echo $?")
        self.assertEqual(
            [lines[0], lines[-1]], ["Usage: killall [OPTION]... [--] NAME...", "1"]
        )
        self.assertEqual(
            self.run_line("killall --verbose miner; echo $?"),
            ["Killed miner(733) with signal 15", "0"],
        )
        self.assertEqual(self.run_line("killall -r 'ngi.*'; echo $?"), ["0"])
        self.assertEqual(self.run_line("killall -I -- CRON; echo $?"), ["0"])
        self.assertEqual(self.listed(), [1, 2, 448])

    def test_pidof(self) -> None:
        self.assertEqual(self.run_line("pidof nginx"), ["502 501"])
        self.assertEqual(self.run_line("pidof cron"), ["610"])
        self.assertEqual(self.run_line("pidof /usr/sbin/cron"), ["610"])
        self.assertEqual(self.run_line("pidof nosuch cron miner"), ["610 733"])
        self.assertEqual(self.run_line("pidof cro; echo $?"), ["1"])
        self.assertEqual(self.run_line("pidof; echo $?"), ["1"])
        self.assertEqual(self.run_line("kill $(pidof miner); echo $?"), ["0"])
        self.assertNotIn(733, self.listed())

    def test_pidof_options(self) -> None:
        self.assertEqual(self.run_line("pidof -s nginx"), ["502"])
        self.assertEqual(self.run_line("pidof -o 502 nginx"), ["501"])
        self.assertEqual(self.run_line("pidof -o502,501 nginx; echo $?"), ["1"])
        self.assertEqual(self.run_line("pidof -d, nginx"), ["502,501"])
        self.assertEqual(self.run_line("pidof -d : nginx"), ["502:501"])


class KillAsAnotherUserTests(unittest.TestCase):
    def test_only_own_processes(self) -> None:
        server = FakeServer()
        server.process = [dict(row) for row in PROCESSES]
        avatar = FakeAvatar(server)
        avatar.username = "phil"
        proto = HoneyPotInteractiveProtocol(avatar)
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        tr.clear()
        proto.lineReceived(
            b"kill 733; echo $?; /bin/kill 733; echo $?; "
            b"pkill cron; /usr/bin/killall cron; echo $?"
        )
        output = tr.value().decode()
        proto.connectionLost()
        self.assertEqual(
            output.splitlines()[:7],
            [
                "-bash: kill: (733) - Operation not permitted",
                "1",
                "/bin/kill: (733): Operation not permitted",
                "1",
                "pkill: killing pid 610 failed: Operation not permitted",
                "cron(610): Operation not permitted",
                "cron: no process found",
            ],
        )
        self.assertIn(733, [int(row["PID"]) for row in server.process])


class KillWithoutProcessListTests(unittest.TestCase):
    def test_without_a_process_list(self) -> None:
        proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        tr.clear()
        proto.lineReceived(b"kill -9 1 $$; echo $?; pkill -9 nosuch; echo $?")
        output = tr.value().decode()
        proto.connectionLost()
        self.assertEqual(output[: -len(PROMPT)].splitlines(), ["0", "1"])
