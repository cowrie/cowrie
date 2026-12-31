# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests how the s3 output plugin reads its certificate option, and
# ABOUTME: which files it uploads. It starts with a real botocore session;
# ABOUTME: nothing is sent.

from __future__ import annotations

import unittest
from configparser import ConfigParser
from typing import Any
from unittest.mock import patch

from twisted.internet import defer, threads

try:
    from botocore.stub import Stubber

    from cowrie.output import s3

    _HAS_BOTOCORE = True
except ImportError:
    _HAS_BOTOCORE = False


def _start(**options: str) -> Any:
    """The plugin, started with ``options``."""
    config = ConfigParser()
    config["output_s3"] = {
        "bucket": "b",
        "region": "eu-west-1",
        "access_key_id": "id",
        "secret_access_key": "key",
        **options,
    }
    with patch.object(s3, "CowrieConfig", config):
        return s3.Output()


@unittest.skipUnless(_HAS_BOTOCORE, "botocore is not installed")
class CertificateOptionTests(unittest.TestCase):
    def verify_of(self, **options: str) -> Any:
        """What the plugin tells botocore about checking the certificate
        when it starts with ``options``."""
        return _start(**options).client._endpoint.http_session._verify

    def test_certificate_is_checked_by_default(self) -> None:
        self.assertTrue(self.verify_of())

    def test_verify_cert_off_turns_the_check_off(self) -> None:
        self.assertFalse(self.verify_of(verify_cert="false"))

    def test_verify_cert_on_keeps_the_check(self) -> None:
        self.assertTrue(self.verify_of(verify_cert="true"))


@unittest.skipUnless(_HAS_BOTOCORE, "botocore is not installed")
class UploadTests(unittest.TestCase):
    def upload(self, head_status: int, uploaded: bool) -> None:
        """Upload a file when S3 answers ``head_status`` to the question if
        it is there already. ``uploaded`` tells if it has to be sent."""
        out = _start()
        with Stubber(out.client) as stub:
            if head_status == 200:
                stub.add_response("head_object", {}, {"Bucket": "b", "Key": "sha"})
            else:
                stub.add_client_error(
                    "head_object", str(head_status), http_status_code=head_status
                )
            if uploaded:
                stub.add_response("put_object", {})
            failures: list[Any] = []
            with patch.object(threads, "deferToThread", defer.maybeDeferred):
                out.upload("sha", __file__).addErrback(failures.append)
            stub.assert_no_pending_responses()
        self.assertEqual(bool(failures), head_status == 500)
        self.assertEqual("sha" in out.seen, not failures)

    def test_missing_file_is_uploaded(self) -> None:
        self.upload(404, uploaded=True)

    def test_missing_file_is_uploaded_without_listbucket(self) -> None:
        """S3 answers 403 for a missing object if the credentials have no
        s3:ListBucket permission."""
        self.upload(403, uploaded=True)

    def test_existing_file_is_not_uploaded(self) -> None:
        self.upload(200, uploaded=False)

    def test_other_errors_stop_the_upload(self) -> None:
        self.upload(500, uploaded=False)


if __name__ == "__main__":
    unittest.main()
