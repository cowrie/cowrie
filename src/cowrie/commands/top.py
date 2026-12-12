# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: top in batch mode, as procps-ng 4.0.2 prints it: the summary lines
# ABOUTME: and the tasks ps lists, with uptime and memory of the emulated machine.

"""
top takes its numbers from where the other commands take theirs: the task list
is the one ps prints (the operator's process list plus this session's own
processes), the uptime is the one uptime reports and the memory lines follow
/proc/meminfo.

Batch mode (-b) prints its frames and ends. Without -b a real top repaints the
screen until q is pressed; here it prints one frame and waits for q or CTRL-C.
"""

from __future__ import annotations

import getopt
import posixpath
import time
from typing import Any

from cowrie.core import utils
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands = {}

VERSION = "top from procps-ng 4.0.2\n"

USAGE = """
Usage:
 top [options]

Options:
 -b, --batch-mode                run in non-interactive batch mode
 -c, --cmdline-toggle            reverse last remembered 'c' state
 -d, --delay =SECS [.TENTHS]     iterative delay as SECS [.TENTHS]
 -E, --scale-summary-mem =SCALE  set mem as: k,m,g,t,p,e for SCALE
 -e, --scale-task-mem =SCALE     set mem with: k,m,g,t,p for SCALE
 -H, --threads-show              show tasks plus all their threads
 -i, --idle-toggle               reverse last remembered 'i' state
 -n, --iterations =NUMBER        exit on maximum iterations NUMBER
 -O, --list-fields               output all field names, then exit
 -o, --sort-override =FIELD      force sorting on this named FIELD
 -p, --pid =PIDLIST              monitor only the tasks in PIDLIST
 -S, --accum-time-toggle         reverse last remembered 'S' state
 -s, --secure-mode               run with secure mode restrictions
 -U, --filter-any-user =USER     show only processes owned by USER
 -u, --filter-only-euser =USER   show only processes owned by USER
 -w, --width [=COLUMNS]          change print width [,use COLUMNS]
 -1, --single-cpu-toggle         reverse last remembered '1' state

 -h, --help                      display this help text, then exit
 -V, --version                   output version information & exit

For more details see top(1).
"""

HEADER = (
    "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND"
)

# Without a terminal top assumes 80 columns and leaves the last one empty; a
# line cut to fit ends in "+".
WIDTH = 79

# Seconds between two frames unless -d says otherwise.
DELAY = 3.0

# More frames than this are not printed, whatever -n asks for.
MAX_FRAMES = 20

# Options that print a text and end.
INFO = {"-h": USAGE, "-V": VERSION}

# The tasks ps prints when the operator's process list is missing.
FALLBACK_TASKS: list[dict[str, Any]] = [
    {"PID": 1, "USER": "root", "STAT": "Ss", "VSZ": 2150400, "RSS": 704512, "MEM": 0.1, "TIME": 0.07, "COMMAND": "init [2]"},
    {"PID": 2, "USER": "root", "STAT": "S<", "COMMAND": "[kthreadd]"},
]  # fmt: skip


def comm_of(command: str) -> str:
    """The name top shows for a task: the program without its path and
    arguments, a kernel thread without its brackets."""
    command = command.strip()
    if command.startswith("[") and command.endswith("]"):
        return command[1:-1]
    words = command.split()
    if not words:
        return ""
    return posixpath.basename(words[0]).lstrip("-").rstrip(":")[:15]


def kib(size: int) -> str:
    """A memory size in KiB as top prints it: the plain number while it fits
    the column, then in GiB."""
    if size > 9_999_999:
        return f"{size / 1048576:.1f}g"
    return str(size)


def getopt_message(err: getopt.GetoptError) -> str:
    """The wording of top for an option getopt rejects."""
    if "requires argument" in err.msg:
        return f"option requires an argument -- '{err.opt}'"
    return f"invalid option -- '{err.opt}'"


class Command_top(HoneyPotCommand):
    def start(self) -> None:
        try:
            opts, _operands = getopt.gnu_getopt(
                self.args, "bcd:E:e:Hin:Oo:p:SsU:u:w1hV"
            )
        except getopt.GetoptError as err:
            self.fail(f"top: {getopt_message(err)}")
            return

        self.batch = False
        self.cmdline = False
        self.only_pids: set[int] | None = None
        self.only_user: str | None = None
        self.frames = 1
        self.unlimited = True
        self.delay = DELAY
        for opt, value in opts:
            if opt in INFO:
                self.write(INFO[opt])
                self.exit(0)
                return
            problem = self.option(opt, value)
            if problem:
                self.fail(f"top: {problem}")
                return

        if not self.batch and not getattr(self.protocol.terminal, "has_pty", True):
            self.fail("top: failed tty get")
            return
        if self.batch and self.unlimited:
            self.frames = MAX_FRAMES
        self.frames = min(self.frames, MAX_FRAMES)

        self.frame()

    def option(self, opt: str, value: str) -> str | None:
        """Take one option. Returns what top says when its argument is bad."""
        if opt == "-b":
            self.batch = True
        elif opt == "-c":
            self.cmdline = True
        elif opt == "-n":
            try:
                frames = int(value) if value.isdigit() else 0
            except ValueError:
                frames = 0
            if frames < 1:
                return f"bad iterations argument '{value}'"
            self.frames = frames
            self.unlimited = False
        elif opt == "-d":
            try:
                self.delay = float(value)
            except ValueError:
                return f"bad delay interval '{value}'"
            # "nan" is a float too, and no delay a timer can take.
            if not self.delay >= 0:
                return "-d requires positive argument"
        elif opt == "-p":
            try:
                self.only_pids = {int(pid) for pid in value.split(",")}
            except ValueError:
                return f"bad pid '{value}'"
        elif opt in ("-u", "-U"):
            self.only_user = value
        return None

    def fail(self, message: str) -> None:
        self.errorWrite(message + "\n")
        self.exit(1)

    def frame(self) -> None:
        """Print one frame, then the next after the delay or end."""
        self.write(self.render())
        self.frames -= 1
        if not self.batch:
            # Interactive: stay until q or CTRL-C, as a real top does.
            return
        if self.frames > 0:
            self.write("\n")
            self.callLater(self.delay, self.frame)
        else:
            self.exit(0)

    def lineReceived(self, line: str) -> None:
        if line.strip() in ("q", "Q"):
            self.exit(0)

    # -- data -----------------------------------------------------------------

    def tasks(self) -> list[dict[str, Any]]:
        """The tasks ps lists: the operator's process list, then the SSH
        server, the login shell and this top."""
        listed = getattr(self.protocol.user.server, "process", None)
        rows = [dict(row) for row in (listed or FALLBACK_TASKS)]
        user = str(self.user["username"])
        shell = self.protocol.cmdstack[0] if self.protocol.cmdstack else None
        shell_pid = getattr(shell, "pid", self.ppid)
        sshd_pid = getattr(shell, "ppid", shell_pid - 1)
        session = [
            (sshd_pid, "root", "Ss", 14904, 8960, f"sshd: {user}@pts/0"),
            (shell_pid, user, "Ss", 8168, 4864, "-bash"),
            (self.pid, user, "R+", 11600, 5248, " ".join(["top", *self.args])),
        ]
        for pid, owner, stat, virt, res, command in session:
            rows.append(
                {
                    "PID": pid,
                    "USER": owner,
                    "STAT": stat,
                    "VSZ": virt * 1024,
                    "RSS": res * 1024,
                    "MEM": 0.1,
                    "COMMAND": command,
                }
            )
        if self.only_pids is not None:
            rows = [row for row in rows if row["PID"] in self.only_pids]
        if self.only_user is not None:
            rows = [row for row in rows if str(row["USER"]) == self.only_user]
        # top sorts by CPU share; equal shares stay in PID order.
        rows.sort(key=lambda row: (-float(row.get("CPU", 0.0)), int(row["PID"])))
        return rows

    def memory(self) -> dict[str, int]:
        """The values of the emulated /proc/meminfo, in kB."""
        try:
            text = self.fs.file_contents("/proc/meminfo").decode(errors="replace")
        except (FileNotFound, IsADirectoryError):
            return {}
        values = {}
        for line in text.splitlines():
            name, _, rest = line.partition(":")
            number = rest.split()
            if number and number[0].isdigit():
                values[name] = int(number[0])
        return values

    # -- output ---------------------------------------------------------------

    def summary(self, tasks: list[dict[str, Any]]) -> list[str]:
        running = sum(1 for row in tasks if str(row.get("STAT", "S")).startswith("R"))
        mem = self.memory()
        total = mem.get("MemTotal", 0)
        free = mem.get("MemFree", 0)
        cache = (
            mem.get("Buffers", 0) + mem.get("Cached", 0) + mem.get("SReclaimable", 0)
        )
        # As free computes it: a kernel without MemAvailable reports MemFree.
        available = mem.get("MemAvailable") or free
        if available > total:
            available = free
        swap_total = mem.get("SwapTotal", 0)
        swap_free = mem.get("SwapFree", 0)

        def mib(kb: int) -> str:
            return f"{kb / 1024:9.1f}"

        return [
            "top - {} up {},  1 user,  load average: 0.00, 0.00, 0.00".format(
                time.strftime("%H:%M:%S"), utils.uptime(self.protocol.uptime())
            ),
            f"Tasks: {len(tasks):3d} total, {running:3d} running, "
            f"{len(tasks) - running:3d} sleeping,   0 stopped,   0 zombie",
            "%Cpu(s):  0.0 us,  0.0 sy,  0.0 ni,100.0 id,  0.0 wa,  0.0 hi,"
            "  0.0 si,  0.0 st ",
            f"MiB Mem :{mib(total)} total,{mib(free)} free,"
            f"{mib(total - available)} used,{mib(cache)} buff/cache     ",
            f"MiB Swap:{mib(swap_total)} total,{mib(swap_free)} free,"
            f"{mib(swap_total - swap_free)} used.{mib(available)} avail Mem ",
        ]

    def task_line(self, row: dict[str, Any]) -> str:
        stat = str(row.get("STAT", "S")) or "S"
        if "<" in stat:
            priority, nice = "0", -20
        elif "N" in stat:
            priority, nice = "39", 19
        else:
            priority, nice = "20", 0
        virt = int(row.get("VSZ", 0)) // 1024
        res = int(row.get("RSS", 0)) // 1024
        # The share of resident memory backed by files: about three quarters
        # for an ordinary process.
        shared = res * 3 // 4
        # ps prints the list's TIME as minutes.seconds.
        spent = float(row.get("TIME", 0.0))
        minutes = int(spent)
        seconds = min(59, round((spent - minutes) * 100))
        command = str(row.get("COMMAND", ""))
        name = command.strip() if self.cmdline else comm_of(command)
        user = str(row.get("USER", "root"))
        if len(user) > 8:
            user = user[:7] + "+"
        line = (
            f"{int(row['PID']):7d} {user:<8} {priority:>3} {nice:3d} {kib(virt):>7} "
            f"{kib(res):>6} {kib(shared):>6} {stat[:1]} "
            f"{float(row.get('CPU', 0.0)):5.1f} {float(row.get('MEM', 0.0)):5.1f} "
            f"{minutes:3d}:{seconds:02d}.00 {name}"
        )
        if len(line) > WIDTH:
            line = line[: WIDTH - 1] + "+"
        return line

    def render(self) -> str:
        tasks = self.tasks()
        lines = [*self.summary(tasks), "", HEADER]
        lines.extend(self.task_line(row) for row in tasks)
        return "\n".join(lines) + "\n"


commands["/usr/bin/top"] = Command_top
commands["top"] = Command_top
