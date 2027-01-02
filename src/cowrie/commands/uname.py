# SPDX-FileCopyrightText: 2010 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

"""
uname command
"""

from __future__ import annotations

from cowrie.core.config import CowrieConfig
from cowrie.shell.command import HoneyPotCommand

commands = {}


def hardware_platform() -> str:
    return CowrieConfig.get("shell", "hardware_platform", fallback="x86_64")


def kernel_name() -> str:
    return CowrieConfig.get("shell", "kernel_name", fallback="Linux")


def kernel_version() -> str:
    return CowrieConfig.get("shell", "kernel_version", fallback="3.2.0-4-amd64")


def kernel_build_string() -> str:
    return CowrieConfig.get(
        "shell", "kernel_build_string", fallback="#1 SMP Debian 3.2.68-1+deb7u1"
    )


def operating_system() -> str:
    return CowrieConfig.get("shell", "operating_system", fallback="GNU/Linux")


def uname_help() -> str:
    return """Usage: uname [OPTION]...
Print certain system information.  With no OPTION, same as -s.

  -a, --all                print all information, in the following order,
                             except omit -p and -i if unknown:
  -s, --kernel-name        print the kernel name
  -n, --nodename           print the network node hostname
  -r, --kernel-release     print the kernel release
  -v, --kernel-version     print the kernel version
  -m, --machine            print the machine hardware name
  -p, --processor          print the processor type (non-portable)
  -i, --hardware-platform  print the hardware platform (non-portable)
  -o, --operating-system   print the operating system
      --help     display this help and exit
      --version  output version information and exit

GNU coreutils online help: <http://www.gnu.org/software/coreutils/>
Full documentation at: <http://www.gnu.org/software/coreutils/uname>
or available locally via: info '(coreutils) uname invocation'\n
"""


def uname_version() -> str:
    return """uname (GNU coreutils) 9.1
Copyright (C) 2022 Free Software Foundation, Inc.
License GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.

Written by David MacKenzie.
"""


def uname_get_some_help() -> str:
    return "Try 'uname --help' for more information."


def uname_fail_long(arg: str) -> str:
    return f"uname: unrecognized option '{arg}'\n{uname_get_some_help()}\n"


def uname_fail_short(arg: str) -> str:
    return f"uname: invalid option -- '{arg}'\n{uname_get_some_help()}\n"


def uname_fail_extra(arg: str) -> str:
    # Note: These are apostrophes, not single quotation marks.
    return f"uname: extra operand ‘{arg}’\n{uname_get_some_help()}\n"


def uname_fail_ambiguous(arg: str, possibilities: list[str]) -> str:
    listed = " ".join(f"'--{long}'" for long in possibilities)
    return (
        f"uname: option '{arg}' is ambiguous; possibilities: {listed}\n"
        f"{uname_get_some_help()}\n"
    )


def uname_fail_argument(long: str) -> str:
    return (
        f"uname: option '--{long}' doesn't allow an argument\n"
        f"{uname_get_some_help()}\n"
    )


class Command_uname(HoneyPotCommand):
    def full_uname(self) -> str:
        return f"{kernel_name()} {self.protocol.hostname} {kernel_version()} {kernel_build_string()} {hardware_platform()} {operating_system()}\n"

    def call(self) -> None:
        opts = {
            "name": False,
            "release": False,
            "version": False,
            "os": False,
            "node": False,
            "machine": False,
            "processor": False,
            "platform": False,
        }
        # -a leaves out -p and -i when they are unknown, as GNU uname does.
        everything = False

        flags = [
            (["a", "all"], "__ALL__"),
            (["s", "kernel-name"], "name"),
            (["r", "kernel-release"], "release"),
            (["v", "kernel-version"], "version"),
            (["o", "operating-system"], "os"),
            (["n", "nodename"], "node"),
            (["m", "machine"], "machine"),
            (["p", "processor"], "processor"),
            (["i", "hardware-platform"], "platform"),
        ]

        if not self.args:
            # IF no params output default
            self.write(f"{kernel_name()}\n")
            return

        # Long options in GNU's order, so an ambiguous prefix lists its
        # possibilities as GNU does. --sysname and --release are aliases
        # GNU accepts but does not list in --help.
        long_options = [
            ("all", "__ALL__"),
            ("kernel-name", "name"),
            ("sysname", "name"),
            ("nodename", "node"),
            ("kernel-release", "release"),
            ("release", "release"),
            ("kernel-version", "version"),
            ("machine", "machine"),
            ("processor", "processor"),
            ("hardware-platform", "platform"),
            ("operating-system", "os"),
            ("help", "__HELP__"),
            ("version", "__VERSION__"),
        ]
        options_done = False

        # getopt-style parsing
        for a in self.args:
            a = a.strip()
            arg_block = []

            if options_done:
                self.errorWrite(uname_fail_extra(a))
                self.exit_code = 1
                return
            if a == "--":
                options_done = True
                continue
            if a.startswith("--"):
                # GNU getopt_long takes any unique prefix of a long option.
                name, separator, _value = a[2:].partition("=")
                matches = [
                    (long, target)
                    for long, target in long_options
                    if long.startswith(name)
                ]
                exact = [match for match in matches if match[0] == name]
                if exact:
                    matches = exact
                if not matches:
                    self.errorWrite(uname_fail_long(a))
                    self.exit_code = 1
                    return
                if len(matches) > 1:
                    self.errorWrite(
                        uname_fail_ambiguous(a, [long for long, _ in matches])
                    )
                    self.exit_code = 1
                    return
                long, target = matches[0]
                if separator:
                    self.errorWrite(uname_fail_argument(long))
                    self.exit_code = 1
                    return
                # Help and version print as soon as they are read, so they
                # win over invalid args after them. There is no -h, and
                # invalid args before them still fail.
                if target == "__HELP__":
                    self.write(uname_help())
                    return
                if target == "__VERSION__":
                    self.write(uname_version())
                    return
                if target == "__ALL__":
                    everything = True
                    for key in opts:
                        opts[key] = True
                else:
                    opts[target] = True
                continue
            if a.startswith("-"):
                # letter by letter
                a = a[1:]
                if len(a) == 0:
                    self.errorWrite(uname_fail_extra("-"))
                    self.exit_code = 1
                    return

                for split_arg in a:
                    arg_block.append(split_arg)
            else:
                self.errorWrite(uname_fail_extra(a))
                self.exit_code = 1
                return

            for arg in arg_block:
                arg_parsed = False

                # Find a possible flag for each arg.
                for possible_args, target_opt in flags:
                    if arg not in possible_args:
                        continue

                    arg_parsed = True  # Got a hit!

                    # Set all opts for -a/--all, single opt otherwise:
                    if target_opt == "__ALL__":
                        everything = True
                        for key in opts:
                            opts[key] = True
                    else:
                        opts[target_opt] = True

                    break  # Next arg please

                if not arg_parsed:
                    self.errorWrite(uname_fail_short(arg))
                    self.exit_code = 1
                    return

        # All the options set, let's get the output
        output = []

        if opts["name"]:
            output.append(kernel_name())
        if opts["node"]:
            output.append(self.protocol.hostname)
        if opts["release"]:
            output.append(kernel_version())
        if opts["version"]:
            output.append(kernel_build_string())
        if opts["machine"]:
            output.append(hardware_platform())
        # Debian's uname does not know the processor type or hardware platform.
        if not everything:
            output.extend("unknown" for key in ("processor", "platform") if opts[key])
        if opts["os"]:
            output.append(operating_system())

        if len(output) < 1:
            output.append(kernel_name())

        self.write(" ".join(output) + "\n")


commands["/bin/uname"] = Command_uname
commands["uname"] = Command_uname
