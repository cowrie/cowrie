# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the MISP output plugin with the pymisp client replaced.
# ABOUTME: Covers which sessions are exported and how samples are looked up.

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

try:
    from cowrie.output.misp import Output

    have_misp = True
except ImportError:
    have_misp = False


@unittest.skipIf(not have_misp, "pymisp not installed")
class TestMispOutput(unittest.TestCase):
    def _make_output(self, **settings: str) -> tuple[Output, MagicMock]:
        misp_api = MagicMock()
        misp_api.search.return_value = {"Attribute": []}
        env = {
            f"COWRIE_OUTPUT_MISP_{key.upper()}": val for key, val in settings.items()
        }
        with (
            patch.dict(os.environ, env),
            patch("cowrie.output.misp.PyMISP", return_value=misp_api),
        ):
            output = Output()
        return output, misp_api

    def test_session_export_on_close_and_shutdown(self) -> None:
        cases: tuple[tuple[dict[str, str], str, dict[str, str], bool], ...] = (
            ({}, "cowrie.login.success", {"username": "test"}, True),
            ({}, "cowrie.command.input", {"input": "pwd"}, True),
            ({}, "cowrie.login.failed", {"username": "test"}, False),
            (
                {"require_session_indicators": "true"},
                "cowrie.login.success",
                {"username": "test"},
                False,
            ),
            (
                {"require_session_indicators": "true"},
                "cowrie.command.input",
                {"input": "pwd"},
                False,
            ),
            (
                {"require_session_indicators": "true"},
                "cowrie.command.input",
                {"input": "chmod +x sample"},
                True,
            ),
            (
                {"require_session_indicators": "true"},
                "cowrie.session.file_download",
                {"url": "https://example.invalid/sample"},
                True,
            ),
            (
                {"require_session_indicators": "true"},
                "cowrie.session.file_upload",
                {"shasum": "0" * 64},
                True,
            ),
            (
                {
                    "require_session_indicators": "true",
                    "handle_session_events": "false",
                },
                "cowrie.session.file_upload",
                {"shasum": "0" * 64},
                False,
            ),
        )
        context = {
            "session": "abc123",
            "src_ip": "192.0.2.1",
            "timestamp": "2026-11-30T00:00:00Z",
        }
        for shutdown in (False, True):
            for settings, eventid, fields, should_export in cases:
                with self.subTest(
                    shutdown=shutdown, settings=settings, eventid=eventid
                ):
                    output, misp_api = self._make_output(**settings)
                    output.write({**context, "eventid": eventid, **fields})
                    if shutdown:
                        output.stop()
                    else:
                        output.write({**context, "eventid": "cowrie.session.closed"})

                    self.assertEqual(misp_api.add_event.call_count, int(should_export))
                    self.assertEqual(output.session_tracking, {})
                    output.stop()
                    self.assertEqual(misp_api.add_event.call_count, int(should_export))

    def test_file_download_lookup_uses_md5(self) -> None:
        data = b"malicious payload"
        with tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data)
            outfile = f.name
        self.addCleanup(os.remove, outfile)

        output, misp_api = self._make_output()
        output.write(
            {
                "eventid": "cowrie.session.file_download",
                "session": "abc123",
                "src_ip": "10.0.0.1",
                "outfile": outfile,
                "shasum": "deadbeef",
            }
        )

        misp_api.search.assert_called_once()
        kwargs = misp_api.search.call_args.kwargs
        self.assertEqual(kwargs["type_attribute"], "malware-sample")
        self.assertEqual(kwargs["value"], hashlib.md5(data).hexdigest())

    def test_missing_outfile_skips_lookup(self) -> None:
        output, misp_api = self._make_output()

        output.write(
            {
                "eventid": "cowrie.session.file_download",
                "session": "abc123",
                "src_ip": "10.0.0.1",
                "outfile": "/nonexistent/path/file",
                "shasum": "deadbeef",
            }
        )

        misp_api.search.assert_not_called()


if __name__ == "__main__":
    unittest.main()
