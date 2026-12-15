# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests the limit on how many entries one connection adds to its filesystem.
# ABOUTME: Files, directories and copied trees all count; cp also says when it copies into itself.

from __future__ import annotations

import errno
import os
import unittest
from typing import Any
from unittest.mock import patch

from cowrie.shell import fs
from cowrie.test.test_error_prefix import run_exec

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"


def _tree() -> list[Any]:
    """A directory holding one file: two entries."""
    return [
        "d",
        fs.T_DIR,
        0,
        0,
        4096,
        0o755,
        0,
        [["f", fs.T_FILE, 0, 0, 0, 0o644, 0, [], None, None]],
        None,
        None,
    ]


class EntryLimitTests(unittest.TestCase):
    def setUp(self) -> None:
        self.fs = fs.HoneyPotFilesystem("arch", "/root")

    def test_a_copied_tree_counts_every_entry_in_it(self) -> None:
        self.fs.copy_entry(_tree(), "/tmp", "copy")
        self.assertTrue(self.fs.exists("/tmp/copy/f"))
        self.assertEqual(self.fs.newcount, 2)

    def test_a_copy_is_independent_of_its_source(self) -> None:
        source = _tree()
        self.fs.copy_entry(source, "/tmp", "copy")
        self.fs.copy_entry(source, "/tmp", "again")
        copied = self.fs.getfile("/tmp/copy/f")
        assert copied is not None
        copied[fs.A_NAME] = "changed"
        self.assertTrue(self.fs.exists("/tmp/again/f"))

    @patch.object(fs.HoneyPotFilesystem, "MAX_NEW_ENTRIES", 3)
    def test_a_copy_past_the_limit_is_refused_whole(self) -> None:
        self.fs.copy_entry(_tree(), "/tmp", "first")
        with self.assertRaises(OSError) as raised:
            self.fs.copy_entry(_tree(), "/tmp", "second")
        self.assertEqual(raised.exception.errno, errno.EDQUOT)
        self.assertFalse(self.fs.exists("/tmp/second"))
        self.assertEqual(self.fs.newcount, 2)

    @patch.object(fs.HoneyPotFilesystem, "MAX_NEW_ENTRIES", 3)
    def test_files_directories_and_copies_share_one_limit(self) -> None:
        self.fs.mkdir("/tmp/a", 0, 0, 4096, 0o755)
        self.assertTrue(self.fs.mkfile("/tmp/b", 0, 0, 0, 0o644))
        with self.assertRaises(OSError):
            self.fs.copy_entry(_tree(), "/tmp", "c")
        self.fs.mkdir("/tmp/e", 0, 0, 4096, 0o755)
        self.assertFalse(self.fs.mkfile("/tmp/f", 0, 0, 0, 0o644))
        with self.assertRaises(OSError):
            self.fs.mkdir("/tmp/g", 0, 0, 4096, 0o755)
        self.assertEqual(self.fs.newcount, 3)


class CopyCommandTests(unittest.TestCase):
    def test_copying_a_directory_into_itself_is_reported_as_cp_does(self) -> None:
        """GNU cp says so and exits 1, but still makes the one copy."""
        self.assertEqual(
            run_exec(
                b"mkdir -p /tmp/a/sub; touch /tmp/a/f; "
                b"cp -r /tmp/a /tmp/a/b; echo rc=$?; "
                b"cp -r /tmp/a/ /tmp/a/sub; echo rc=$?; "
                b"find /tmp/a/b; find /tmp/a/sub/a"
            ),
            b"cp: cannot copy a directory, '/tmp/a', into itself, '/tmp/a/b'\n"
            b"rc=1\n"
            b"cp: cannot copy a directory, '/tmp/a/', into itself, '/tmp/a/sub/a'\n"
            b"rc=1\n"
            b"/tmp/a/b\n/tmp/a/b/sub\n/tmp/a/b/f\n"
            b"/tmp/a/sub/a\n/tmp/a/sub/a/sub\n/tmp/a/sub/a/f\n/tmp/a/sub/a/b\n"
            b"/tmp/a/sub/a/b/sub\n/tmp/a/sub/a/b/f\n",
        )

    def test_copying_the_whole_filesystem_is_refused(self) -> None:
        """It holds more entries than one connection may add."""
        self.assertEqual(
            run_exec(b"cp -r / /tmp/x; echo rc=$?; ls -d /tmp/x"),
            b"cp: cannot create directory '/tmp/x': Disk quota exceeded\n"
            b"rc=1\n"
            b"ls: cannot access '/tmp/x': No such file or directory\n",
        )

    def test_writing_to_a_copy_leaves_the_original_alone(self) -> None:
        """Both start out on one backing file, the artifact that is stored
        at logout; neither may write it in place."""
        self.assertEqual(
            run_exec(
                b"echo a > /tmp/f; cp /tmp/f /tmp/g; echo b >> /tmp/g; "
                b"mkdir /tmp/d; echo a > /tmp/d/f; cp -r /tmp/d /tmp/e; "
                b"echo c > /tmp/d/f; "
                b"cat /tmp/f; echo =; cat /tmp/g; echo =; cat /tmp/e/f"
            ),
            b"a\n=\na\nb\n=\na\n",
        )

    def test_the_quota_error_has_linux_wording(self) -> None:
        with patch.object(fs.HoneyPotFilesystem, "MAX_NEW_ENTRIES", 0):
            self.assertEqual(
                run_exec(b"mkdir /tmp/x"),
                b"mkdir: cannot create directory '/tmp/x': Disk quota exceeded\n",
            )

    def test_a_file_copy_past_the_limit_is_refused(self) -> None:
        with patch.object(fs.HoneyPotFilesystem, "MAX_NEW_ENTRIES", 1):
            self.assertEqual(
                run_exec(b"cp /etc/passwd /tmp/p; cp /etc/passwd /tmp/q; echo rc=$?"),
                b"cp: cannot create regular file '/tmp/q': Disk quota exceeded\nrc=1\n",
            )


if __name__ == "__main__":
    unittest.main()
