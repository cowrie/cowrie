# SPDX-FileCopyrightText: 2015 Adam Ringwood <adam@nexadmin.com>
# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# Simple elasticsearch logger

from __future__ import annotations

from typing import Any
from urllib.parse import urlsplit

from elasticsearch import Elasticsearch, NotFoundError

import cowrie.core.output
from cowrie.core.config import CowrieConfig


def node_url(host: str, port: str, use_ssl: bool) -> str:
    """
    The URL of the Elasticsearch node. ``host`` is a bare name or address, or
    a full URL; a port it names wins over ``port``.
    """
    if "://" not in host:
        if host.count(":") > 1 and not host.startswith("["):
            # an IPv6 address
            host = f"[{host}]"
        host = f"{'https' if use_ssl else 'http'}://{host}"
    url = urlsplit(host)
    if use_ssl and url.scheme != "https":
        # do not send events and credentials unencrypted
        msg = f"output_elasticsearch: ssl is enabled, but host uses {url.scheme}://"
        raise ValueError(msg)
    if url.port is None:
        url = url._replace(netloc=f"{url.netloc}:{port}")
    return url.geturl()


class Output(cowrie.core.output.Output):
    """
    elasticsearch output
    """

    index: str
    pipeline: str | None
    es: Any

    def start(self):
        host = CowrieConfig.get("output_elasticsearch", "host")
        port = CowrieConfig.get("output_elasticsearch", "port")
        self.index = CowrieConfig.get("output_elasticsearch", "index")
        self.pipeline = (
            CowrieConfig.get("output_elasticsearch", "pipeline", fallback=None) or None
        )
        # new options (creds + https)
        username = CowrieConfig.get("output_elasticsearch", "username", fallback=None)
        password = CowrieConfig.get("output_elasticsearch", "password", fallback=None)
        use_ssl = CowrieConfig.getboolean("output_elasticsearch", "ssl", fallback=False)
        ca_certs = CowrieConfig.get("output_elasticsearch", "ca_certs", fallback=None)
        verify_certs = CowrieConfig.getboolean(
            "output_elasticsearch", "verify_certs", fallback=True
        )

        options: dict[str, Any] = {}
        # connect
        if (username is not None) and (password is not None):
            options["basic_auth"] = (username, password)

        url = node_url(host, port, use_ssl)
        if url.startswith("https://"):
            options["ssl_show_warn"] = False
            options["verify_certs"] = verify_certs
            if verify_certs and ca_certs:
                options["ca_certs"] = ca_certs

        self.es = Elasticsearch(url, **options)

        self.check_index()

        # ensure geoip pipeline is well set up
        if self.pipeline == "geoip":
            # create a new feature if it does not exist yet
            self.check_geoip_mapping()
            # ensure the geoip pipeline is setup
            self.check_geoip_pipeline()

    def check_index(self):
        """
        This function check whether the index exists.
        """
        if not self.es.indices.exists(index=self.index):
            # create index
            self.es.indices.create(index=self.index)

    def check_geoip_mapping(self):
        """
        This function ensures that the right mapping is set up
        to convert source ip (src_ip) into geo data.
        """
        # Add mapping (to add geo field -> for geoip)
        # The new feature is named 'geo'.
        # You can put mappings several times, if it exists the
        # PUT requests will be ignored.
        self.es.indices.put_mapping(
            index=self.index,
            properties={"geo": {"properties": {"location": {"type": "geo_point"}}}},
        )

    def check_geoip_pipeline(self):
        """
        This function aims to set at least a geoip pipeline
        to map IP to geo locations
        """
        try:
            # check if the geoip pipeline exists. An error
            # is raised if the pipeline does not exist
            self.es.ingest.get_pipeline(id=self.pipeline)
        except NotFoundError:
            # geoip pipeline
            self.es.ingest.put_pipeline(
                id=self.pipeline,
                description="Add geoip info",
                processors=[
                    {
                        "geoip": {
                            "field": "src_ip",  # input field of the pipeline (source address)
                            "target_field": "geo",  # output field of the pipeline (geo data)
                            "database_file": "GeoLite2-City.mmdb",
                        }
                    }
                ],
            )

    def stop(self):
        pass

    def write(self, event):
        self.es.index(index=self.index, document=event, pipeline=self.pipeline)
