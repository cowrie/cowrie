# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: /proc/mounts must list the filesystems of the emulated machine, and
# ABOUTME: mount and df must agree with it.

from __future__ import annotations

import os
import unittest

from cowrie.shell.protocol import HoneyPotInteractiveProtocol
from cowrie.test.fake_server import FakeAvatar, FakeServer
from cowrie.test.fake_transport import FakeTransport

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

PROMPT = b"root@unitTest:~# "

# Two lines a telnet botnet sends after its login (2026-11). The first ends
# every process that has mounted something over its /proc/<pid> entry to hide.
BOT_MOUNT_KILLER = (
    b'while read -r line; do case $line in *"/proc/"*) pid=${line##*/proc/}; '
    b"kill -9 ${pid%% *}; ;; esac; done < /proc/mounts"
)
# Another bot asks only this and leaves when nothing comes back.
BOT_MOUNTS_QUESTION = b"cat /proc/mounts; /bin/busybox GJKAG"


class ProcMountsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.proto = HoneyPotInteractiveProtocol(FakeAvatar(FakeServer()))
        self.tr = FakeTransport("", "31337")
        self.proto.makeConnection(self.tr)
        self.tr.clear()

    def tearDown(self) -> None:
        self.proto.connectionLost()

    def run_line(self, line: bytes) -> bytes:
        """Send one line, return only the bytes it produced (prompt stripped)."""
        self.tr.clear()
        self.proto.lineReceived(line)
        out: bytes = self.tr.value()
        if out.endswith(PROMPT):
            out = out[: -len(PROMPT)]
        return out

    def mounts(self) -> list[list[bytes]]:
        out = self.run_line(b"cat /proc/mounts")
        self.assertTrue(out.endswith(b"\n"), out)
        return [line.split(b" ") for line in out.splitlines()]

    def test_every_line_has_the_six_fields_of_fstab(self) -> None:
        rows = self.mounts()
        self.assertGreater(len(rows), 5)
        for row in rows:
            self.assertEqual(len(row), 6, row)
            self.assertEqual(row[4:], [b"0", b"0"], row)
            self.assertTrue(row[1].startswith(b"/"), row)

    def test_lists_what_every_linux_has(self) -> None:
        by_point = {row[1]: row for row in self.mounts()}
        self.assertEqual(by_point[b"/proc"][:3], [b"proc", b"/proc", b"proc"])
        self.assertEqual(by_point[b"/sys"][2], b"sysfs")
        self.assertEqual(by_point[b"/dev"][2], b"devtmpfs")
        self.assertEqual(by_point[b"/dev/pts"][2], b"devpts")
        root = by_point[b"/"]
        self.assertTrue(root[0].startswith(b"/dev/"), root)
        self.assertIn(b"rw", root[3].split(b","))

    def test_mount_points_exist(self) -> None:
        for row in self.mounts():
            point = row[1].decode()
            self.assertTrue(self.proto.fs.isdir(point), point)

    def test_writable_memory_filesystems_are_listed(self) -> None:
        """Bots read the list to find a place they may write to."""
        writable = {
            row[1]
            for row in self.mounts()
            if row[2] == b"tmpfs" and b"rw" in row[3].split(b",")
        }
        self.assertIn(b"/dev/shm", writable)
        self.assertIn(b"/run", writable)

    def test_sizes_follow_the_memory_of_the_machine(self) -> None:
        meminfo = self.proto.fs.file_contents("/proc/meminfo").decode()
        total = int(meminfo.split("MemTotal:")[1].split()[0])
        options = {row[1]: row[3].decode() for row in self.mounts()}
        run_size = int(options[b"/run"].split("size=")[1].split("k")[0])
        dev_size = int(options[b"/dev"].split("size=")[1].split("k")[0])
        # /run gets a tenth of the memory, /dev a little less than half
        self.assertAlmostEqual(run_size, total / 10, delta=8)
        self.assertLess(dev_size, total / 2)
        self.assertGreater(dev_size, total / 2 - 65536)

    def test_same_list_under_the_other_names(self) -> None:
        expected = self.run_line(b"cat /proc/mounts")
        self.assertEqual(self.run_line(b"cat /proc/self/mounts"), expected)
        self.assertEqual(self.run_line(b"cat /etc/mtab"), expected)
        self.assertEqual(self.run_line(b"cd /proc && cat mounts; cd"), expected)

    def test_bot_question_gets_an_answer(self) -> None:
        out = self.run_line(BOT_MOUNTS_QUESTION)
        self.assertIn(b"proc /proc proc rw,", out)
        self.assertTrue(out.endswith(b"GJKAG: applet not found\n"), out)

    def test_bot_mount_killer_runs_silently(self) -> None:
        """A machine nobody hides on has no mount below /proc/<pid>: the loop
        reads every line, kills nothing and prints nothing."""
        self.assertEqual(self.run_line(BOT_MOUNT_KILLER), b"")
        self.assertEqual(self.run_line(b"echo $?"), b"0\n")

    def test_no_line_names_a_mount_below_proc(self) -> None:
        for row in self.mounts():
            self.assertNotIn(b"/proc/", b" ".join(row), row)

    def test_read_loop_sees_every_line(self) -> None:
        out = self.run_line(
            b"n=0; while read -r dev point rest; do n=$((n+1)); done < /proc/mounts; echo $n"
        )
        self.assertEqual(int(out), len(self.mounts()))

    # mount and df report the same filesystems as /proc/mounts.

    def test_mount_prints_the_same_filesystems(self) -> None:
        expected = [
            b"%s on %s type %s (%s)" % (row[0], row[1], row[2], row[3])
            for row in self.mounts()
        ]
        self.assertEqual(self.run_line(b"mount").splitlines(), expected)

    def test_df_names_the_same_root_device(self) -> None:
        root = next(row[0] for row in self.mounts() if row[1] == b"/")
        lines = self.run_line(b"df").splitlines()
        self.assertTrue(lines[0].startswith(b"Filesystem"), lines)
        table = {line.split()[-1]: line.split()[0] for line in lines[1:]}
        self.assertEqual(table[b"/"], root)
        mounted = {row[1] for row in self.mounts()}
        for point in table:
            self.assertIn(point, mounted)
