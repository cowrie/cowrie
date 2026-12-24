# SPDX-FileCopyrightText: 2026 Bungic
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The cuckoo and malshare plugins submit each captured file, also a
# ABOUTME: file made with a shell redirect, whose event has no URL.

from __future__ import annotations

import os
import tempfile
import unittest
from typing import Any
from unittest.mock import Mock, patch

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

from cowrie.output import cuckoo, malshare

SHASUM = "a" * 64


class SubmitNameTests(unittest.TestCase):
    def _submitted_name(self, module: Any, method: str, **extra: str) -> str:
        with patch.object(module.Output, "start", lambda self: None):
            out = module.Output()
        submit = Mock()
        setattr(out, method, submit)
        out.write(
            {
                "eventid": "cowrie.session.file_download",
                "session": "s1",
                "outfile": "/tmp/x",
                "shasum": SHASUM,
                **extra,
            }
        )
        submit.assert_called_once()
        outfile, name = submit.call_args[0]
        self.assertEqual(outfile, "/tmp/x")
        return str(name)

    def test_name(self) -> None:
        for module, method in ((cuckoo, "_maybe_postfile"), (malshare, "postfile")):
            with self.subTest(module=module.__name__):
                self.assertEqual(
                    self._submitted_name(module, method, destfile="/tmp/run.sh"), SHASUM
                )
                self.assertEqual(
                    self._submitted_name(module, method, url="http://192.0.2.1/"),
                    SHASUM,
                )
                self.assertEqual(
                    self._submitted_name(module, method, url="http://192.0.2.1/a/x86"),
                    "x86",
                )


if __name__ == "__main__":
    unittest.main()
