# SPDX-FileCopyrightText: 2027 Fayaz Noor
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: hostname as hostname 3.23 (Debian 12) has it: prints the name and
# ABOUTME: the addresses of the host, or sets the name from NAME or -F FILE.

from __future__ import annotations

import getopt
import re

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound

commands: dict[str, type[HoneyPotCommand]] = {}

USAGE = """Usage: hostname [-b] {hostname|-F file}         set host name (from file)
       hostname [-a|-A|-d|-f|-i|-I|-s|-y]       display formatted name
       hostname                                 display host name

       {yp,nis,}domainname {nisdomain|-F file}  set NIS domain name (from file)
       {yp,nis,}domainname                      display NIS domain name

       dnsdomainname                            display dns domain name

       hostname -V|--version|-h|--help          print info and exit

Program name:
       {yp,nis,}domainname=hostname -y
       dnsdomainname=hostname -d

Program options:
    -a, --alias            alias names
    -A, --all-fqdns        all long host names (FQDNs)
    -b, --boot             set default hostname if none available
    -d, --domain           DNS domain name
    -f, --fqdn, --long     long host name (FQDN)
    -F, --file             read host name or NIS domain name from given file
    -i, --ip-address       addresses for the host name
    -I, --all-ip-addresses all addresses for the host
    -s, --short            short host name
    -y, --yp, --nis        NIS/YP domain name

Description:
   This command can get or set the host name or the NIS domain name. You can
   also get the DNS domain or the FQDN (fully qualified domain name).
   Unless you are using bind or NIS for host lookups you can change the
   FQDN (Fully Qualified Domain Name) and the DNS domain name (which is
   part of the FQDN) in the /etc/hosts file.
"""

LONG_OPTIONS = {
    "alias": "a",
    "all-fqdns": "A",
    "all-ip-addresses": "I",
    "boot": "b",
    "domain": "d",
    "file=": "F",
    "fqdn": "f",
    "help": "h",
    "ip-address": "i",
    "long": "f",
    "nis": "y",
    "short": "s",
    "version": "V",
    "yp": "y",
}

# The longest name that sethostname(2) takes
MAX_LENGTH = 64


class Command_hostname(HoneyPotCommand):
    """
    hostname [-b] [NAME | -F FILE]
    hostname -a | -A | -d | -f | -i | -I | -s | -y
    """

    def call(self) -> None:
        try:
            opts, operands = getopt.gnu_getopt(
                self.args, "aAbdF:fhiIsVy", list(LONG_OPTIONS)
            )
        except getopt.GetoptError as err:
            self.errorWrite(f"hostname: {self.describe(err)}\n")
            self.usage()
            return

        show = ""
        file = None
        for name, value in opts:
            option = name[1:]
            if name.startswith("--"):
                option = LONG_OPTIONS.get(name[2:]) or LONG_OPTIONS[f"{name[2:]}="]
            if option == "h":
                self.usage()
                return
            if option == "V":
                self.write("hostname 3.23\n")
                return
            if option == "F":
                file = value
            elif option != "b":
                # The last one counts
                show = option

        if len(operands) > 1 or (operands and (show or file is not None)):
            self.usage()
        elif file is not None:
            self.set_from_file(file)
        elif operands:
            self.set_name(operands[0])
        else:
            self.show(show)

    def show(self, option: str) -> None:
        name = self.protocol.hostname
        short, _, domain = name.partition(".")
        if option == "y":
            self.fail("Local domain name not set")
        elif option == "d":
            if domain:
                self.write(f"{domain}\n")
        elif option == "i":
            # The address Debian gives the name of the host in /etc/hosts
            self.write("127.0.1.1\n")
        elif option == "I":
            # The addresses of ifconfig without the loopback ones
            addresses = [self.protocol.kippoIP, self.protocol.kippoIPv6]
            self.write("".join(f"{ip} " for ip in addresses if ip) + "\n")
        elif option == "A":
            # As for a host without an address that has a name in the DNS
            self.write("\n")
        elif option == "a":
            self.write(f"{short if domain else ''}\n")
        else:
            self.write(f"{short if option == 's' else name}\n")

    def set_from_file(self, file: str) -> None:
        """Set the name to the first line of file that isn't empty or a comment."""
        path = self.fs.resolve_path(file, self.cwd)
        try:
            text = self.fs.file_contents(path).decode(errors="replace")
        except IsADirectoryError:
            text = ""
        except (FileNotFound, FileNotFoundError):
            self.fail("No such file or directory")
            return
        lines = [line.strip() for line in text.splitlines()]
        self.set_name(next((x for x in lines if x and not x.startswith("#")), ""))

    def set_name(self, name: str) -> None:
        if any(
            not re.fullmatch(r"[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?", label)
            for label in name.split(".")
        ):
            self.fail("the specified hostname is invalid")
        elif self.user["uid"] != 0:
            self.fail("you must be root to change the host name")
        elif len(name) > MAX_LENGTH:
            self.fail("name too long")
        else:
            self.protocol.hostname = name

    def describe(self, err: getopt.GetoptError) -> str:
        """The wording of GNU getopt_long for an option it rejects."""
        if err.msg.startswith("option --"):
            if err.msg.endswith("requires argument"):
                return f"option '--{err.opt}' requires an argument"
            if err.msg.endswith("must not have an argument"):
                return f"option '--{err.opt}' doesn't allow an argument"
            if "not a unique prefix" in err.msg:
                return f"option '--{err.opt}' is ambiguous"
            return f"unrecognized option '--{err.opt}'"
        if err.msg.endswith("requires argument"):
            return f"option requires an argument -- '{err.opt}'"
        return f"invalid option -- '{err.opt}'"

    def usage(self) -> None:
        self.write(USAGE)
        self.exit_code = 255

    def fail(self, message: str) -> None:
        self.errorWrite(f"hostname: {message}\n")
        self.exit_code = 1


commands["/bin/hostname"] = Command_hostname
commands["/usr/bin/hostname"] = Command_hostname
commands["hostname"] = Command_hostname
