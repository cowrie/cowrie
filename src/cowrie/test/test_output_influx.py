# SPDX-FileCopyrightText: 2026 Bungic
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The influx output plugin stores logins with and without a password.

from __future__ import annotations

import os
import sys
import tempfile
import types
import unittest
from unittest.mock import Mock, patch

os.environ["COWRIE_HONEYPOT_DATA_PATH"] = "data"
os.environ["COWRIE_HONEYPOT_DOWNLOAD_PATH"] = tempfile.gettempdir()
os.environ["COWRIE_SHELL_FILESYSTEM"] = "src/cowrie/data/fs.pickle"

try:
    import influxdb  # noqa: F401
except ImportError:
    # influxdb is an optional dependency
    _influxdb = types.ModuleType("influxdb")
    _influxdb.InfluxDBClient = Mock  # type: ignore[attr-defined]
    _exceptions = types.ModuleType("influxdb.exceptions")
    _exceptions.InfluxDBClientError = type(  # type: ignore[attr-defined]
        "InfluxDBClientError", (Exception,), {}
    )
    sys.modules["influxdb"] = _influxdb
    sys.modules["influxdb.exceptions"] = _exceptions

from cowrie.output import influx


class OutputInfluxTests(unittest.TestCase):
    def test_logins_are_stored(self) -> None:
        """A login with a public key has no password."""
        for eventid in ("cowrie.login.success", "cowrie.login.failed"):
            for extra, password in (
                ({"password": "toor"}, "toor"),
                ({"key": "ssh-rsa AAAA"}, ""),
            ):
                with self.subTest(eventid=eventid, extra=extra):
                    with patch.object(influx.Output, "start", lambda self: None):
                        out = influx.Output()
                    out.client = Mock()
                    out.write(
                        {
                            "eventid": eventid,
                            "session": "s1",
                            "src_ip": "192.0.2.1",
                            "username": "root",
                            **extra,
                        }
                    )
                    (point,) = out.client.write_points.call_args[0][0]
                    self.assertEqual(point["fields"]["username"], "root")
                    self.assertEqual(point["fields"]["password"], password)


if __name__ == "__main__":
    unittest.main()
