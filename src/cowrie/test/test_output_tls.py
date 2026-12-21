# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests that output plugins check the certificate of an HTTPS server.
# ABOUTME: A real TLS handshake runs in memory against a self-signed server.

from __future__ import annotations

import datetime
import unittest
import warnings
from configparser import ConfigParser
from typing import Any
from unittest.mock import patch

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from twisted.internet import ssl
from twisted.internet.protocol import Factory, Protocol
from twisted.internet.task import Clock
from twisted.protocols.tls import TLSMemoryBIOFactory
from twisted.test.iosim import connectedServerAndClient
from twisted.web.client import BrowserLikePolicyForHTTPS

from cowrie.output import cuckoo, graylog, splunk

HOST = "logs.example"


def self_signed(host: str) -> ssl.PrivateCertificate:
    """A certificate for ``host`` that no authority signed: what a log
    server on a private network usually has, and what anyone in the path
    can present too."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, host)])
    now = datetime.datetime.now(datetime.UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
        .sign(key, hashes.SHA256())
    )
    pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ) + certificate.public_bytes(serialization.Encoding.PEM)
    loaded: ssl.PrivateCertificate = ssl.PrivateCertificate.loadPEM(pem)
    return loaded


SELF_SIGNED = self_signed(HOST)


class Received(Protocol):
    """Keeps what arrives."""

    def __init__(self) -> None:
        self.data = b""

    def dataReceived(self, data: bytes) -> None:
        self.data += data


def reaches_self_signed_server(policy: Any) -> bool:
    """Whether a client with the HTTPS ``policy`` gets data through to a
    server that presents the self-signed certificate."""
    clock = Clock()
    received = Received()
    server_factory = TLSMemoryBIOFactory(
        SELF_SIGNED.options(), False, Factory.forProtocol(lambda: received), clock
    )
    client_factory = TLSMemoryBIOFactory(
        policy.creatorForNetloc(HOST.encode(), 443),
        True,
        Factory.forProtocol(Protocol),
        clock,
    )
    with warnings.catch_warnings():
        # Twisted hands pyOpenSSL its own key and certificate objects, which
        # pyOpenSSL has deprecated.
        warnings.simplefilter("ignore", DeprecationWarning)
        client, _, pump = connectedServerAndClient(
            lambda: server_factory.buildProtocol(None),
            lambda: client_factory.buildProtocol(None),
            greet=False,
        )
        pump.flush()
        client.write(b"event")
        # TLS holds a small write back until the next turn of the reactor.
        clock.advance(0)
        pump.flush()
    return received.data == b"event"


# The plugin, its config section, and the options it cannot start without.
PLUGINS: tuple[tuple[Any, str, dict[str, str]], ...] = (
    (graylog, "output_graylog", {"url": f"https://{HOST}/gelf"}),
    (splunk, "output_splunk", {"url": f"https://{HOST}/event", "token": "t"}),
    (
        cuckoo,
        "output_cuckoo",
        {"url_base": f"https://{HOST}", "user": "u", "passwd": "p", "force": "0"},
    ),
)


def policy_of(module: Any, section: str, options: dict[str, str]) -> Any:
    """The HTTPS policy the plugin in ``module`` gives its HTTP agent when it
    starts with ``options``."""
    config = ConfigParser()
    config[section] = options
    with (
        patch.object(module, "CowrieConfig", config),
        patch.object(module.client, "Agent") as agent,
    ):
        module.Output()
    return agent.call_args.args[1]


class CertificateVerificationTests(unittest.TestCase):
    def test_server_with_a_trusted_certificate_is_reached(self) -> None:
        """The check below refuses the self-signed server for want of trust,
        not for a fault in its certificate."""
        trusting = BrowserLikePolicyForHTTPS(trustRoot=SELF_SIGNED)
        self.assertTrue(reaches_self_signed_server(trusting))

    def test_self_signed_server_is_refused_by_default(self) -> None:
        for module, section, options in PLUGINS:
            with self.subTest(section=section):
                policy = policy_of(module, section, options)
                self.assertFalse(reaches_self_signed_server(policy))

    def test_self_signed_server_is_reached_with_verify_cert_off(self) -> None:
        for module, section, options in PLUGINS:
            with self.subTest(section=section):
                policy = policy_of(module, section, {**options, "verify_cert": "false"})
                self.assertTrue(reaches_self_signed_server(policy))

    def test_verify_cert_on_refuses_the_self_signed_server(self) -> None:
        for module, section, options in PLUGINS:
            with self.subTest(section=section):
                policy = policy_of(module, section, {**options, "verify_cert": "true"})
                self.assertFalse(reaches_self_signed_server(policy))


if __name__ == "__main__":
    unittest.main()
