# SPDX-FileCopyrightText: 2026 HyeonBin Im
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The elasticsearch output plugin must only use arguments that the
# ABOUTME: pinned client accepts, and connect with the default configuration.

from __future__ import annotations

import unittest
from configparser import ConfigParser
from typing import Any
from unittest.mock import patch

try:
    import elasticsearch as _client  # noqa: F401

    from cowrie.output import elasticsearch

    _HAS_ELASTICSEARCH = True
except ImportError:
    _HAS_ELASTICSEARCH = False

EVENT = {"eventid": "cowrie.login.failed", "src_ip": "192.0.2.1"}


@unittest.skipUnless(_HAS_ELASTICSEARCH, "elasticsearch is not installed")
class OutputElasticsearchTests(unittest.TestCase):
    def _start(self, **options: str) -> Any:
        """Run start() with a real client whose index check does no I/O."""
        config = ConfigParser()
        config["output_elasticsearch"] = {
            "host": "localhost",
            "port": "9200",
            "index": "cowrie",
            **options,
        }
        with patch.object(elasticsearch.Output, "start", lambda self: None):
            out: Any = elasticsearch.Output()
        with (
            patch.object(elasticsearch, "CowrieConfig", config),
            patch.object(elasticsearch.Output, "check_index"),
            patch.object(elasticsearch.Output, "check_geoip_mapping"),
            patch.object(elasticsearch.Output, "check_geoip_pipeline"),
        ):
            out.start()
        self.addCleanup(out.es.close)
        return out

    def _url(self, out: Any) -> str:
        return str(next(iter(out.es.transport.node_pool.all())).base_url)

    def test_default_config_connects_over_http(self) -> None:
        out = self._start()
        self.assertEqual(self._url(out), "http://localhost:9200")
        self.assertIsNone(out.pipeline)

    def test_ssl_connects_over_https_with_credentials(self) -> None:
        out = self._start(
            ssl="true", verify_certs="false", username="elastic", password="secret"
        )
        self.assertEqual(self._url(out), "https://localhost:9200")
        self.assertIn("authorization", out.es._headers)

    def test_scheme_in_host_is_kept(self) -> None:
        out = self._start(host="http://es.example")
        self.assertEqual(self._url(out), "http://es.example:9200")

    def test_ssl_with_http_host_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "ssl is enabled"):
            self._start(host="http://es.example", ssl="true")

    def test_https_host_applies_tls_options_in_any_case(self) -> None:
        for host in ("https://es.example", "HTTPS://es.example"):
            out = self._start(host=host, verify_certs="false")
            node = next(iter(out.es.transport.node_pool.all()))
            self.assertEqual(self._url(out), "https://es.example:9200")
            self.assertFalse(node.config.verify_certs)

    def test_write_indexes_the_event(self) -> None:
        out = self._start(pipeline="geoip")
        with patch.object(out.es, "perform_request") as request:
            out.write(EVENT)
        method, path = request.call_args.args
        self.assertEqual((method, path), ("POST", "/cowrie/_doc"))
        self.assertEqual(request.call_args.kwargs["params"], {"pipeline": "geoip"})
        self.assertEqual(request.call_args.kwargs["body"], EVENT)


if __name__ == "__main__":
    unittest.main()
