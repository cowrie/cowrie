# SPDX-FileCopyrightText: 2026 HyeonBin Im
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The elasticsearch output plugin must only use arguments that the
# ABOUTME: pinned client accepts, and connect with the default configuration.

from __future__ import annotations

import json
import unittest
from configparser import ConfigParser
from typing import Any, NamedTuple
from unittest.mock import patch

try:
    from elastic_transport import ApiResponseMeta, HttpHeaders, Urllib3HttpNode

    from cowrie.output import elasticsearch

    _HAS_ELASTICSEARCH = True
except ImportError:
    _HAS_ELASTICSEARCH = False

EVENT = {"eventid": "cowrie.login.failed", "src_ip": "192.0.2.1"}

GEO_MAPPING = {
    "properties": {"geo": {"properties": {"location": {"type": "geo_point"}}}}
}
GEOIP_PIPELINE = {
    "description": "Add geoip info",
    "processors": [
        {
            "geoip": {
                "field": "src_ip",
                "target_field": "geo",
                "database_file": "GeoLite2-City.mmdb",
            }
        }
    ],
}


class Response(NamedTuple):
    meta: Any
    body: bytes


class Server:
    """An Elasticsearch server with nothing in it, standing in at the client's
    HTTP layer. It keeps each request it is sent, and what the client that
    sent it was configured with."""

    def __init__(self) -> None:
        self.requests: list[tuple[str, str, Any]] = []
        self.headers: list[dict[str, str]] = []
        self.nodes: list[Any] = []

    def perform_request(
        self,
        node: Any,
        method: str,
        target: str,
        body: bytes | None = None,
        headers: Any = None,
        request_timeout: Any = None,
    ) -> Any:
        self.requests.append((method, target, json.loads(body) if body else None))
        self.headers.append(dict(headers or {}))
        self.nodes.append(node)
        # Nothing exists yet: no index, no pipeline.
        status = 404 if method in ("HEAD", "GET") else 200
        meta = ApiResponseMeta(
            status=status,
            http_version="1.1",
            headers=HttpHeaders(
                {
                    "x-elastic-product": "Elasticsearch",
                    "content-type": "application/json",
                }
            ),
            duration=0.0,
            node=node.config,
        )
        return Response(meta, b"{}")


@unittest.skipUnless(_HAS_ELASTICSEARCH, "elasticsearch is not installed")
class NodeUrlTests(unittest.TestCase):
    def test_url_is_built_from_host_port_and_ssl(self) -> None:
        for host, use_ssl, expected in (
            ("localhost", False, "http://localhost:9200"),
            ("localhost", True, "https://localhost:9200"),
            ("http://es.example", False, "http://es.example:9200"),
            ("https://es.example", False, "https://es.example:9200"),
            ("https://es.example", True, "https://es.example:9200"),
            ("HTTPS://es.example", False, "https://es.example:9200"),
            # a port named in host wins over the port option
            ("es.example:9243", False, "http://es.example:9243"),
            ("https://es.example:9243", True, "https://es.example:9243"),
            ("::1", False, "http://[::1]:9200"),
            ("[::1]", True, "https://[::1]:9200"),
            ("http://[::1]:9243", False, "http://[::1]:9243"),
        ):
            with self.subTest(host=host, use_ssl=use_ssl):
                self.assertEqual(
                    elasticsearch.node_url(host, "9200", use_ssl), expected
                )

    def test_ssl_with_a_host_that_is_not_https_is_refused(self) -> None:
        for host in ("http://es.example", "ftp://es.example"):
            with self.subTest(host=host):
                with self.assertRaisesRegex(ValueError, "ssl is enabled"):
                    elasticsearch.node_url(host, "9200", True)


@unittest.skipUnless(_HAS_ELASTICSEARCH, "elasticsearch is not installed")
class OutputElasticsearchTests(unittest.TestCase):
    def setUp(self) -> None:
        self.server = Server()
        patcher = patch.object(
            Urllib3HttpNode,
            "perform_request",
            autospec=True,
            side_effect=self.server.perform_request,
        )
        patcher.start()
        self.addCleanup(patcher.stop)

    def _start(self, **options: str) -> Any:
        """Start the plugin with the real client, talking to the server."""
        config = ConfigParser()
        config["output_elasticsearch"] = {
            "host": "localhost",
            "port": "9200",
            "index": "cowrie",
            **options,
        }
        with patch.object(elasticsearch, "CowrieConfig", config):
            out: Any = elasticsearch.Output()
        self.addCleanup(out.es.close)
        return out

    def test_default_config_creates_the_index_and_writes_to_it(self) -> None:
        out = self._start()
        out.write(EVENT)
        self.assertEqual(
            self.server.requests,
            [
                ("HEAD", "/cowrie", None),
                ("PUT", "/cowrie", None),
                ("POST", "/cowrie/_doc", EVENT),
            ],
        )
        self.assertEqual(self.server.nodes[0].base_url, "http://localhost:9200")
        self.assertNotIn("authorization", self.server.headers[0])

    def test_geoip_pipeline_is_set_up_and_used(self) -> None:
        out = self._start(pipeline="geoip")
        out.write(EVENT)
        self.assertEqual(
            self.server.requests,
            [
                ("HEAD", "/cowrie", None),
                ("PUT", "/cowrie", None),
                ("PUT", "/cowrie/_mapping", GEO_MAPPING),
                ("GET", "/_ingest/pipeline/geoip", None),
                ("PUT", "/_ingest/pipeline/geoip", GEOIP_PIPELINE),
                ("POST", "/cowrie/_doc?pipeline=geoip", EVENT),
            ],
        )

    def test_empty_pipeline_is_no_pipeline(self) -> None:
        out = self._start(pipeline="")
        out.write(EVENT)
        self.assertEqual(self.server.requests[-1], ("POST", "/cowrie/_doc", EVENT))

    def test_ssl_connects_over_https_with_credentials(self) -> None:
        self._start(
            ssl="true", verify_cert="false", username="elastic", password="secret"
        )
        node = self.server.nodes[0]
        self.assertEqual(node.base_url, "https://localhost:9200")
        self.assertFalse(node.config.verify_certs)
        self.assertEqual(
            self.server.headers[0]["authorization"], "Basic ZWxhc3RpYzpzZWNyZXQ="
        )

    def test_https_host_applies_tls_options_without_the_ssl_option(self) -> None:
        self._start(host="https://es.example", verify_cert="false")
        node = self.server.nodes[0]
        self.assertEqual(node.base_url, "https://es.example:9200")
        self.assertFalse(node.config.verify_certs)

    def test_https_checks_the_certificate_by_default(self) -> None:
        self._start(host="https://es.example")
        self.assertTrue(self.server.nodes[0].config.verify_certs)

    def test_ssl_with_http_host_does_not_start(self) -> None:
        with self.assertRaisesRegex(ValueError, "ssl is enabled"):
            self._start(host="http://es.example", ssl="true")
        self.assertEqual(self.server.requests, [])


if __name__ == "__main__":
    unittest.main()
