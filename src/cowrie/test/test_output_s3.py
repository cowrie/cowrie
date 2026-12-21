# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests how the s3 output plugin reads its certificate option.
# ABOUTME: The plugin starts with a real botocore session; nothing is sent.

from __future__ import annotations

import unittest
from configparser import ConfigParser
from typing import Any
from unittest.mock import patch

try:
    from cowrie.output import s3

    _HAS_BOTOCORE = True
except ImportError:
    _HAS_BOTOCORE = False


@unittest.skipUnless(_HAS_BOTOCORE, "botocore is not installed")
class CertificateOptionTests(unittest.TestCase):
    def verify_of(self, **options: str) -> Any:
        """What the plugin tells botocore about checking the certificate
        when it starts with ``options``."""
        config = ConfigParser()
        config["output_s3"] = {
            "bucket": "b",
            "region": "eu-west-1",
            "access_key_id": "id",
            "secret_access_key": "key",
            **options,
        }
        with patch.object(s3, "CowrieConfig", config):
            out: Any = s3.Output()
        return out.client._endpoint.http_session._verify

    def test_certificate_is_checked_by_default(self) -> None:
        self.assertTrue(self.verify_of())

    def test_verify_cert_off_turns_the_check_off(self) -> None:
        self.assertFalse(self.verify_of(verify_cert="false"))

    def test_verify_cert_on_keeps_the_check(self) -> None:
        self.assertTrue(self.verify_of(verify_cert="true"))


if __name__ == "__main__":
    unittest.main()
