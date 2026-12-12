# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause
from __future__ import annotations

import os
import re
import tempfile
import time
import unittest
from typing import Any

from cowrie.insults import insults
from cowrie.shell import protocol
from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.eventcapture import CaptureSink, make_exec_transport
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = "root@unitTest:~# "
TITLE = "    PID TTY          TIME CMD"
PS_EF = "ps -ef"
SSHD_NOTTY = "sshd: root@notty"

PROCESSES: list[dict[str, Any]] = [
    {"PID": 1, "USER": "root", "CPU": 0.0, "MEM": 0.9, "VSZ": 180281344, "RSS": 4587520, "TTY": "?", "STAT": "Ss", "START": "Jul22", "TIME": 0.48, "COMMAND": "/lib/systemd/systemd --system --deserialize 20"},
    {"PID": 2, "USER": "root", "CPU": 0.0, "MEM": 0.0, "VSZ": 0, "RSS": 0, "TTY": "?", "STAT": "S<", "START": "Jul22", "TIME": 0.0, "COMMAND": "[kthreadd]"},
    {"PID": 3, "USER": "root", "CPU": 0.0, "MEM": 0.0, "VSZ": 0, "RSS": 0, "TTY": "?", "STAT": "S<", "START": "Jul22", "TIME": 0.0, "COMMAND": "[ksoftirqd/0]"},
    {"PID": 442, "USER": "root", "CPU": 0.0, "MEM": 0.3, "VSZ": 14761984, "RSS": 1708032, "TTY": "tty1", "STAT": "Ss+", "START": "Jul22", "TIME": 0.0, "COMMAND": "/sbin/agetty --noclear tty1 linux"},
    {"PID": 448, "USER": "root", "CPU": 0.0, "MEM": 0.6, "VSZ": 56508416, "RSS": 3067904, "TTY": "?", "STAT": "Ss", "START": "Jul22", "TIME": 0.01, "COMMAND": "/usr/sbin/sshd -D"},
    {"PID": 501, "USER": "www-data", "CPU": 1.5, "MEM": 0.7, "VSZ": 93704192, "RSS": 3760128, "TTY": "?", "STAT": "S", "START": "Jul23", "TIME": 2.05, "COMMAND": "nginx: worker process"},
]  # fmt: skip


class PsTests(unittest.TestCase):
    """ps prints what procps-ng 4.0.2 of Debian 12 prints."""

    def setUp(self) -> None:
        server = FakeServer()
        server.process = [dict(row) for row in PROCESSES]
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


class PsTerminalTests(PsTests):
    def test_plain_lists_this_terminal(self) -> None:
        lines = self.run_line("ps")
        self.assertEqual(lines[0], TITLE)
        self.assertEqual(len(lines), 3)
        self.assertRegex(lines[1], r"^ {2,6}\d+ pts/0    00:00:00 bash$")
        self.assertRegex(lines[2], r"^ {2,6}\d+ pts/0    00:00:00 ps$")

    def test_every_process_in_full(self) -> None:
        lines = self.run_line(PS_EF)
        self.assertEqual(
            lines[0], "UID          PID    PPID  C STIME TTY          TIME CMD"
        )
        self.assertEqual(
            lines[1],
            "root           1       0  0 Jul22 ?        00:00:48 "
            "/lib/systemd/systemd --syste",
        )
        self.assertEqual(
            lines[2], "root           2       0  0 Jul22 ?        00:00:00 [kthreadd]"
        )
        self.assertEqual(
            lines[3],
            "root           3       2  0 Jul22 ?        00:00:00 [ksoftirqd/0]",
        )
        self.assertEqual(len(lines), 1 + len(PROCESSES) + 3)
        self.assertEqual(self.run_line("ps -fe")[1:7], lines[1:7])
        self.assertEqual(self.run_line("ps -A -f")[1:7], lines[1:7])

    def test_the_session_is_one_family(self) -> None:
        """The SSH server process of the connection is a child of the
        listening one, the shell its child and ps a child of the shell."""
        rows = {}
        for line in self.run_line(PS_EF)[1:]:
            fields = line.split(None, 7)
            rows[fields[7]] = (int(fields[1]), int(fields[2]))
        sshd, shell, ps = rows["sshd: root@pts/0"], rows["-bash"], rows[PS_EF]
        self.assertEqual(sshd[1], 448)
        self.assertEqual(shell[1], sshd[0])
        self.assertEqual(ps[1], shell[0])

    def test_the_shell_keeps_its_process_id(self) -> None:
        first = self.run_line("ps")[1].split()[0]
        self.assertEqual(self.run_line("ps")[1].split()[0], first)
        self.assertEqual(self.run_line("echo $$"), [first])

    def test_the_session_started_at_login(self) -> None:
        """The SSH server process and the shell show the time of the login,
        however long the session lasts."""
        self.proto.logintime -= 7260
        login = time.strftime("%H:%M", time.localtime(self.proto.logintime))
        started = {
            fields[7]: fields[4]
            for fields in (line.split(None, 7) for line in self.run_line("ps -efww"))
        }
        self.assertEqual(started["-bash"], login)
        self.assertEqual(started["sshd: root@pts/0"], login)
        self.assertNotEqual(started["ps -efww"], login)

    def test_user_columns(self) -> None:
        lines = self.run_line("ps aux")
        self.assertEqual(
            lines[0],
            "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME "
            "COMMAND",
        )
        self.assertEqual(
            lines[1],
            "root           1  0.0  0.9 176056  4480 ?        Ss   Jul22   0:48 "
            "/lib/systemd/",
        )
        self.assertIn(
            "www-data     501  1.5  0.7  91508  3672 ?        S    Jul23   2:05 "
            "nginx: worker",
            lines,
        )
        self.assertEqual(self.run_line("ps -aux")[1:7], lines[1:7])
        self.assertEqual(self.run_line("ps axu")[1:7], lines[1:7])

    def test_bsd_columns(self) -> None:
        lines = self.run_line("ps ax")
        self.assertEqual(lines[0], "    PID TTY      STAT   TIME COMMAND")
        self.assertEqual(
            lines[1],
            "      1 ?        Ss     0:48 /lib/systemd/systemd --system --deserialize 20",
        )
        self.assertEqual(lines[4], "    442 tty1     Ss+    0:00 /sbin/agetty --noclear tty1 linux")  # fmt: skip

    def test_names_without_arguments(self) -> None:
        lines = self.run_line("ps -e")
        self.assertEqual(lines[0], TITLE)
        self.assertEqual(lines[1], "      1 ?        00:00:48 systemd")
        self.assertEqual(lines[2], "      2 ?        00:00:00 kthreadd")
        self.assertEqual(lines[6], "    501 ?        00:02:05 nginx")

    def test_terminals_of_everyone(self) -> None:
        lines = self.run_line("ps a")
        self.assertEqual(len(lines), 4)
        self.assertTrue(
            lines[1].startswith("    442 tty1     Ss+    0:00 /sbin/agetty")
        )
        self.assertRegex(lines[3], r" pts/0    R\+     0:00 ps a$")

    def test_own_processes_on_every_terminal(self) -> None:
        """The notation without a dash lists the user's processes on any
        terminal, not only on this one."""
        lines = self.run_line("ps u")
        self.assertEqual(len(lines), 4)
        self.assertEqual(
            lines[1],
            "root         442  0.0  0.3  14416  1668 tty1     Ss+  Jul22   0:00 "
            "/sbin/agetty ",
        )
        self.assertRegex(lines[2], r" pts/0    Ss   \d\d:\d\d   0:00 -bash$")
        self.assertRegex(lines[3], r" pts/0    R\+   \d\d:\d\d   0:00 ps u$")
        self.assertEqual(len(self.run_line("ps w")), 4)
        self.assertEqual(len(self.run_line("ps T")), 3)

    def test_own_processes_without_a_terminal(self) -> None:
        lines = self.run_line("ps x")
        commands = [line.split(None, 4)[4] for line in lines[1:]]
        self.assertIn("/usr/sbin/sshd -D", commands)
        self.assertNotIn("nginx: worker process", commands)

    def test_lists(self) -> None:
        self.assertEqual(
            self.run_line("ps -p 1"),
            [TITLE, "      1 ?        00:00:48 systemd"],
        )
        self.assertEqual(self.run_line("ps -u www-data")[1:], ["    501 ?        00:02:05 nginx"])  # fmt: skip
        self.assertEqual(self.run_line("ps -C sshd")[1][:12], "    448 ?   ")
        self.assertEqual(
            self.run_line("ps 1,2")[1:],
            [
                "      1 ?        Ss     0:48 /lib/systemd/systemd --system --deserialize 20",
                "      2 ?        S<     0:00 [kthreadd]",
            ],
        )

    def test_nothing_selected_is_status_1(self) -> None:
        self.assertEqual(
            self.run_line("ps -p 99999; echo $?"),
            [TITLE, "1"],
        )

    def test_width(self) -> None:
        self.assertTrue(all(len(line) <= 80 for line in self.run_line(PS_EF)))
        wide = self.run_line("ps -efww")
        self.assertIn(
            "root           1       0  0 Jul22 ?        00:00:48 "
            "/lib/systemd/systemd --system --deserialize 20",
            wide,
        )
        self.assertTrue(all(len(line) <= 40 for line in self.run_line("export COLUMNS=40; ps -ef")))  # fmt: skip

    def test_output_that_is_not_the_terminal_is_not_cut(self) -> None:
        """ps cuts lines to the width of the terminal it writes to; a pipe
        and a command substitution have none."""
        full = (
            "root           1       0  0 Jul22 ?        00:00:48 "
            "/lib/systemd/systemd --system --deserialize 20"
        )
        self.assertEqual(self.run_line("ps -ef | grep deserialize"), [full])
        self.assertEqual(self.run_line('echo "$(ps -ef)" | grep deserialize'), [full])
        self.assertEqual(self.run_line("ps -ef > /tmp/list; grep deserialize /tmp/list"), [full])  # fmt: skip
        self.assertEqual(self.run_line("ps -ef 2>/dev/null")[1], full[:80])

    def test_long_options_with_a_value_in_the_next_word(self) -> None:
        """--sort, --format, --rows and --lines take a value, in the same
        word after = or in the next one."""
        expected = self.run_line("ps -e")
        for line in (
            "ps -e --sort -rss",
            "ps -e --sort=-rss",
            "ps -e --rows 5",
            "ps -e --lines 5",
        ):
            self.assertEqual(self.run_line(line)[:-1], expected[:-1])
        self.assertEqual(self.run_line("ps -e --format pid; echo $?")[-1], "0")

    def test_every_spelling_of_the_header_options(self) -> None:
        for option in (
            "--no-header",
            "--no-headers",
            "--no-heading",
            "--no-headings",
            "--noheader",
            "--noheaders",
            "--noheading",
            "--noheadings",
        ):
            rows = self.run_line(f"ps {option} -p 1")
            self.assertEqual([row.split()[3] for row in rows], ["systemd"])
        for option in ("--header", "--headers", "--heading", "--headings"):
            self.assertEqual(self.run_line(f"ps {option} -p 1")[0], TITLE)

    def test_unknown_option(self) -> None:
        lines = self.run_line("ps -z; echo $?")
        self.assertEqual(lines[0], "error: unsupported SysV option")
        self.assertEqual(lines[2], "Usage:")
        self.assertEqual(lines[-1], "1")

    def test_option_errors(self) -> None:
        for line, error in (
            ("ps --cols=x", "number of columns must be positive integer"),
            ("ps --cols", "number of columns must be positive integer"),
            ("ps --bogus", "unknown gnu long option"),
            ("ps -p", "list of process IDs must follow -p"),
            ("ps -p x", "process ID list syntax error"),
            ("ps auxz", "unsupported option (BSD syntax)"),
        ):
            lines = self.run_line(f"{line}; echo $?")
            self.assertEqual([lines[0], lines[-1]], [f"error: {error}", "1"])

    def test_numbers_int_does_not_take(self) -> None:
        """A digit outside ASCII and a number of 5000 digits are no process
        ID and no width; ps complains and the shell goes on."""
        for number in ("²", "1" * 5000):
            for line, error in (
                (f"ps -p {number}", "process ID list syntax error"),
                (f"ps --cols {number}", "number of columns must be positive integer"),
            ):
                lines = self.run_line(f"{line}; echo $?")
                self.assertEqual([lines[0], lines[-1]], [f"error: {error}", "1"])
        lines = self.run_line("ps ²; echo $?")
        self.assertEqual([lines[2], lines[-1]], ["Usage:", "1"])
        lines = self.run_line(f"ps {'1' * 5000}; echo $?")
        self.assertEqual(
            [lines[0], lines[-1]], ["error: process ID list syntax error", "1"]
        )

    def test_long_options(self) -> None:
        self.assertEqual(self.run_line("ps --help")[1:3], ["Usage:", " ps [options]"])
        self.assertEqual(
            [row.split()[3] for row in self.run_line("ps --no-headers -p 1")],
            ["systemd"],
        )
        self.assertEqual(
            self.run_line("ps --cols 20 -p 1"),
            ["    PID TTY         ", "      1 ?        00:"],
        )
        for line, pids in (
            ("ps --pid=1 --user www-data", ["1", "501"]),
            ("ps --ppid 1 -p 1", ["1"]),
            ("ps --ppid=1 -p 1", ["1"]),
        ):
            self.assertEqual([row.split()[0] for row in self.run_line(line)[1:]], pids)

    def test_option_letters(self) -> None:
        def pids(line: str) -> list[str]:
            return [row.split()[0] for row in self.run_line(line)]

        self.assertEqual(pids("ps -d")[1:4], ["2", "3", "501"])
        self.assertEqual(pids("ps -p1,448")[1:], ["1", "448"])
        self.assertEqual(len(pids("ps -a")), 2)
        self.assertEqual(len(pids("ps r")), 2)
        self.assertEqual(len(pids("ps hT")), 2)
        self.assertTrue(all(pid.isdigit() for pid in pids("ps hT")))
        self.assertTrue(self.run_line("ps -F -p 1")[0].startswith("UID          PID    PPID  C    SZ"))  # fmt: skip
        self.assertEqual(self.run_line("ps aw")[1], "    442 tty1     Ss+    0:00 /sbin/agetty --noclear tty1 linux")  # fmt: skip

    def test_version(self) -> None:
        self.assertEqual(self.run_line("ps --version"), ["ps from procps-ng 4.0.2"])

    def test_through_a_pipe(self) -> None:
        lines = self.run_line("ps -ef | grep '[s]shd'")
        self.assertEqual(len(lines), 2)
        self.assertTrue(all(re.search(r"sshd", line) for line in lines))


class PsWithoutTerminalTests(unittest.TestCase):
    """A command over SSH without a terminal, as ``ssh host ps`` runs it."""

    def run_line(self, line: str) -> list[str]:
        out = bytearray()
        transport = make_exec_transport(CaptureSink())
        transport.write = out.extend
        transport.errReceived = out.extend
        server = FakeServer()
        server.process = [dict(row) for row in PROCESSES]
        lsp = insults.LoggingServerProtocol(
            protocol.HoneyPotExecProtocol, FakeAvatar(server), line.encode()
        )
        lsp.has_pty = False
        lsp.makeConnection(transport)
        return out.decode().splitlines()

    def test_channels_of_a_connection_share_its_process_ids(self) -> None:
        """Two commands of one connection: the same SSH server process, and
        the second command's processes come after the first's."""
        server = FakeServer()
        server.process = [dict(row) for row in PROCESSES]
        avatar = FakeAvatar(server)
        seen = []
        for _ in range(2):
            out = bytearray()
            transport = make_exec_transport(CaptureSink())
            transport.write = out.extend
            lsp = insults.LoggingServerProtocol(
                protocol.HoneyPotExecProtocol, avatar, b"ps -ef"
            )
            lsp.has_pty = False
            lsp.makeConnection(transport)
            rows = {}
            for line in out.decode().splitlines()[1:]:
                fields = line.split(None, 7)
                rows[fields[7]] = int(fields[1])
            seen.append(rows)
        self.assertEqual(seen[0][SSHD_NOTTY], seen[1][SSHD_NOTTY])
        self.assertGreater(seen[1]["bash -c ps -ef"], seen[0][PS_EF])

    def test_plain_lists_own_processes_without_a_terminal(self) -> None:
        lines = self.run_line("ps")
        names = [line.split()[3] for line in lines[1:]]
        self.assertEqual(names[:3], ["systemd", "kthreadd", "ksoftirqd/0"])
        self.assertIn("sshd", names)
        self.assertNotIn("agetty", names)
        self.assertNotIn("nginx", names)
        self.assertTrue(all(line.split()[1] == "?" for line in lines[1:]))

    def test_lines_are_not_cut(self) -> None:
        self.assertIn(
            "root           1       0  0 Jul22 ?        00:00:48 "
            "/lib/systemd/systemd --system --deserialize 20",
            self.run_line(PS_EF),
        )

    def test_the_session_has_no_terminal(self) -> None:
        commands = [line.split(None, 7)[7] for line in self.run_line(PS_EF)[1:]]
        self.assertIn(SSHD_NOTTY, commands)
        self.assertIn("bash -c ps -ef", commands)

    def test_own_processes_on_a_terminal(self) -> None:
        """Without a terminal the notation without a dash still lists the
        user's processes that have one; T, this terminal, lists none."""
        self.assertEqual(
            self.run_line("ps u; echo $?"),
            [
                "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME "
                "COMMAND",
                "root         442  0.0  0.3  14416  1668 tty1     Ss+  Jul22   0:00 "
                "/sbin/agetty --noclear tty1 linux",
                "0",
            ],
        )
        self.assertEqual(
            self.run_line("ps T; echo $?"),
            ["    PID TTY      STAT   TIME COMMAND", "1"],
        )


class PsFallbackTests(unittest.TestCase):
    def test_without_a_process_list(self) -> None:
        proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        tr = FakeTransport("", "31337")
        proto.makeConnection(tr)
        tr.clear()
        proto.lineReceived(b"ps -e")
        lines = tr.value().decode().splitlines()
        proto.connectionLost()
        self.assertEqual(lines[1], "      1 ?        00:00:07 init")
        self.assertEqual(lines[2], "      2 ?        00:00:00 kthreadd")


if __name__ == "__main__":
    unittest.main()
