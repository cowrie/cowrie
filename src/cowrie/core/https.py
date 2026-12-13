# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Chooses how an output plugin checks the certificate of an HTTPS server.
# ABOUTME: The check is on unless the plugin's verify_cert option turns it off.

from __future__ import annotations

from twisted.internet import ssl
from twisted.web.client import BrowserLikePolicyForHTTPS
from twisted.web.iweb import IPolicyForHTTPS
from zope.interface import implementer


@implementer(IPolicyForHTTPS)
class _AnyCertificate:
    """Takes whatever certificate the server presents, as a server with a
    self-signed certificate needs. Anyone in the path can then pose as it."""

    def creatorForNetloc(self, hostname: bytes, port: int) -> ssl.CertificateOptions:
        return ssl.CertificateOptions(verify=False)


def policy(verify_cert: bool) -> IPolicyForHTTPS:
    """The policy for a ``twisted.web.client.Agent``: with ``verify_cert``
    the server must present a certificate for its name that a trusted
    authority signed, as a browser demands."""
    return BrowserLikePolicyForHTTPS() if verify_cert else _AnyCertificate()
