# SPDX-FileCopyrightText: 2018 Jc2k <john.carr@unrouted.co.uk>
# SPDX-FileCopyrightText: 2018-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
Output plugin for HPFeeds
"""

from __future__ import annotations

import json
from typing import Any

from hpfeeds.twisted import ClientSessionService
from twisted.internet import endpoints, reactor, ssl
from twisted.logger import Logger

import cowrie.core.output
from cowrie.core.config import CowrieConfig


class Output(cowrie.core.output.Output):
    """
    Output plugin for HPFeeds
    """

    _log = Logger()

    channel = "cowrie.sessions"

    # How long a closed session is remembered, for a download that outlives
    # it: an event arriving later than this is dropped.
    late_seconds = 300

    # What a late record repeats of its session.
    STUB_KEYS = (
        "session",
        "startTime",
        "endTime",
        "peerIP",
        "peerPort",
        "hostIP",
        "hostPort",
        "loggedin",
        "version",
        "protocol",
    )

    def start(self):
        if CowrieConfig.has_option("output_hpfeeds3", "channel"):
            self.channel = CowrieConfig.get("output_hpfeeds3", "channel")

        endpoint: Any
        if CowrieConfig.has_option("output_hpfeeds3", "endpoint"):
            endpoint = CowrieConfig.get("output_hpfeeds3", "endpoint")
        else:
            server = CowrieConfig.get("output_hpfeeds3", "server")
            port = CowrieConfig.getint("output_hpfeeds3", "port")

            if CowrieConfig.has_option("output_hpfeeds3", "tlscert"):
                with open(CowrieConfig.get("output_hpfeeds3", "tlscert"), "rb") as fp:
                    authority = ssl.Certificate.loadPEM(fp.read())
                options = ssl.optionsForClientTLS(server, authority)
                endpoint = endpoints.SSL4ClientEndpoint(reactor, server, port, options)
            else:
                endpoint = endpoints.HostnameEndpoint(reactor, server, port)

        ident = CowrieConfig.get("output_hpfeeds3", "identifier")
        secret = CowrieConfig.get("output_hpfeeds3", "secret")

        self.meta = {}
        self.closed = {}

        self.client = ClientSessionService(endpoint, ident, secret)
        self.client.startService()

    def stop(self):
        self.client.stopService()

    def late(self, session, event):
        """
        An event for a session that is not open. The session record has been
        published already, so a download that finished after the session
        closed gets a record of its own: the session's addresses and login,
        the download, and "late": true. Anything else is dropped.
        """
        stub = self.closed.get(session)
        eventid = event["eventid"]
        if stub is None or eventid not in (
            "cowrie.session.file_download",
            "cowrie.session.file_download.failed",
            "cowrie.session.file_upload",
        ):
            return
        failed = eventid == "cowrie.session.file_download.failed"
        urls = [event["url"]] if event.get("url") else []
        if failed and not urls:
            return
        record = dict(
            stub,
            credentials=[],
            commands=[],
            unknownCommands=[],
            ttylog=None,
            urls=[] if failed else urls,
            failedUrls=urls if failed else [],
            hashes=[] if failed else [event["shasum"]],
            late=True,
            lateTime=event["timestamp"],
        )
        self._log.debug("publishing late download to hpfeeds")
        self.client.publish(self.channel, json.dumps(record).encode("utf-8"))

    def write(self, event):
        session = event["session"]
        if event["eventid"] != "cowrie.session.connect" and session not in self.meta:
            self.late(session, event)
            return
        if event["eventid"] == "cowrie.session.connect":
            self.meta[session] = {
                "session": session,
                "startTime": event["timestamp"],
                "endTime": "",
                "peerIP": event["src_ip"],
                "peerPort": event["src_port"],
                "hostIP": event["dst_ip"],
                "hostPort": event["dst_port"],
                "loggedin": None,
                "credentials": [],
                "commands": [],
                "unknownCommands": [],
                "urls": [],
                "failedUrls": [],
                "version": None,
                "ttylog": None,
                "hashes": set(),
                "protocol": event["protocol"],
            }

        elif event["eventid"] == "cowrie.login.success":
            u, p = event["username"], event.get("password")
            self.meta[session]["loggedin"] = (u, p)

        elif event["eventid"] == "cowrie.login.failed":
            u, p = event["username"], event.get("password")
            self.meta[session]["credentials"].append((u, p))

        elif event["eventid"] == "cowrie.command.input":
            c = event["input"]
            self.meta[session]["commands"].append(c)

        elif event["eventid"] == "cowrie.command.failed":
            uc = event["input"]
            self.meta[session]["unknownCommands"].append(uc)

        elif event["eventid"] == "cowrie.session.file_download":
            if "url" in event:
                url = event["url"]
                self.meta[session]["urls"].append(url)
            self.meta[session]["hashes"].add(event["shasum"])

        elif event["eventid"] == "cowrie.session.file_download.failed":
            url = event.get("url")
            if url and url not in self.meta[session]["failedUrls"]:
                self.meta[session]["failedUrls"].append(url)

        elif event["eventid"] == "cowrie.session.file_upload":
            self.meta[session]["hashes"].add(event["shasum"])

        elif event["eventid"] == "cowrie.client.version":
            v = event["version"]
            self.meta[session]["version"] = v

        elif event["eventid"] == "cowrie.log.closed":
            # event["ttylog"]
            with open(event["ttylog"], "rb") as ttylog:
                self.meta[session]["ttylog"] = ttylog.read().hex()

        elif event["eventid"] == "cowrie.session.closed":
            meta = self.meta.pop(session, None)
            if meta:
                self._log.debug("publishing metadata to hpfeeds")
                meta["endTime"] = event["timestamp"]
                meta["hashes"] = list(meta["hashes"])
                # A URL that worked on a later attempt did not fail.
                meta["failedUrls"] = [
                    url for url in meta["failedUrls"] if url not in meta["urls"]
                ]
                self.closed[session] = {key: meta[key] for key in self.STUB_KEYS}
                reactor.callLater(self.late_seconds, self.closed.pop, session, None)
                self.client.publish(self.channel, json.dumps(meta).encode("utf-8"))
