# SPDX-FileCopyrightText: 2027 Fayaz Noor
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for the hostname command. Expected output and exit codes are
# ABOUTME: those of hostname 3.23 on Debian 12.

from __future__ import annotations

from cowrie.commands.hostname import USAGE
from cowrie.test.shell_session import ShellSessionTestCase


class HostnameTests(ShellSessionTestCase):
    """hostname, run through the shell."""

    def setUp(self) -> None:
        super().setUp()
        self.proto.kippoIP = "192.0.2.10"
        self.proto.kippoIPv6 = ""

    def check(self, line: str, expected: str, status: int = 0) -> None:
        with self.subTest(line=line):
            output = self._run(f"{line}; echo $?").decode()
            # The prompt has the name that the host has now
            prompt = f"root@{self.proto.hostname}:~# "
            self.assertEqual(output.removesuffix(prompt), f"{expected}{status}\n")

    def test_options_do_not_change_the_name(self) -> None:
        for option in "aAbdfhiIsVyx":
            self._run(f"hostname -{option}")
            self.check("hostname", "unitTest\n")

    def test_names(self) -> None:
        self.check("hostname -s", "unitTest\n")
        self.check("hostname -f", "unitTest\n")
        self.check("hostname --fqdn", "unitTest\n")
        self.check("hostname -d", "")
        self.check("hostname -a", "\n")
        self.check("hostname -A", "\n")
        self.check("hostname -y", "hostname: Local domain name not set\n", 1)

    def test_names_with_a_domain(self) -> None:
        self.proto.hostname = "web.example.com"
        self.check("hostname", "web.example.com\n")
        self.check("hostname -s", "web\n")
        self.check("hostname --short", "web\n")
        self.check("hostname -f", "web.example.com\n")
        self.check("hostname -d", "example.com\n")
        self.check("hostname -a", "web\n")
        # The last option counts
        self.check("hostname -fs", "web\n")
        self.check("hostname -sf", "web.example.com\n")

    def test_addresses(self) -> None:
        self.check("hostname -i", "127.0.1.1\n")
        self.check("hostname -I", "192.0.2.10 \n")
        self.proto.kippoIPv6 = "2001:db8::10"
        self.check("hostname --all-ip-addresses", "192.0.2.10 2001:db8::10 \n")

    def test_sets_the_name(self) -> None:
        self._run("hostname web-1.example.com")
        self.assertEqual(self.proto.hostname, "web-1.example.com")
        self._run("hostname -b web2")
        self.assertEqual(self.proto.hostname, "web2")

    def test_sets_the_name_from_a_file(self) -> None:
        self._run("printf '# name\\n\\n web3 \\nweb4\\n' > /tmp/name")
        self._run("hostname -F /tmp/name")
        self.assertEqual(self.proto.hostname, "web3")

    def test_refuses_a_bad_name_or_file(self) -> None:
        invalid = "hostname: the specified hostname is invalid\n"
        for name in ("''", "a_b", "a-", "a..b", "-- -I", "-F /etc", "-F /dev/null"):
            self.check(f"hostname {name}", invalid, 1)
        self.check(f"hostname {'a' * 65}", "hostname: name too long\n", 1)
        self.check("hostname -F /nope", "hostname: No such file or directory\n", 1)
        self.assertEqual(self.proto.hostname, "unitTest")

    def test_needs_root_to_set_the_name(self) -> None:
        self.proto.cmdstack[0].user["uid"] = 1000
        output = self._run("hostname web; echo $?")
        self.assertTrue(
            output.startswith(
                b"hostname: you must be root to change the host name\n1\n"
            )
        )
        self.assertEqual(self.proto.hostname, "unitTest")

    def test_usage(self) -> None:
        for line, error in (
            ("hostname -h", ""),
            ("hostname a b", ""),
            ("hostname -s a", ""),
            ("hostname -x", "hostname: invalid option -- 'x'\n"),
            ("hostname --foo", "hostname: unrecognized option '--foo'\n"),
            ("hostname -F", "hostname: option requires an argument -- 'F'\n"),
        ):
            self.check(line, error + USAGE, 255)

    def test_version(self) -> None:
        self.check("hostname -V", "hostname 3.23\n")
