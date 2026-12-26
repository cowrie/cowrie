# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import re

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import PipeProtocol

commands = {}

env_help = """Usage: env [OPTION]... [-] [NAME=VALUE]... [COMMAND [ARG]...]
Set each NAME to VALUE in the environment and run COMMAND.

  -i, --ignore-environment  start with an empty environment
  -0, --null           end each output line with 0 byte rather than newline
  -u, --unset=NAME     remove variable from the environment
      --help     display this help and exit
      --version  output version information and exit

A mere - implies -i.  If no COMMAND, print the resulting environment.
"""

ASSIGNMENT = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$", re.DOTALL)


class Command_env(HoneyPotCommand):
    consumes_stdin = True
    # Set by the child command's exit() before resume() runs.
    last_exit_code: int = 0

    def start(self) -> None:
        ignore = False
        null = False
        unset: list[str] = []
        args = list(self.args)
        index = 0

        while index < len(args):
            arg = args[index]
            if arg == "--":
                index += 1
                break
            if arg == "-":
                ignore = True
                index += 1
                continue
            if arg in ("-i", "--ignore-environment"):
                ignore = True
                index += 1
                continue
            if arg in ("-0", "--null"):
                null = True
                index += 1
                continue
            if arg == "--help":
                self.write(env_help)
                self.exit()
                return
            if arg == "--version":
                self.write("env (GNU coreutils) 9.4\n")
                self.exit()
                return
            if arg == "-u" or arg == "--unset":
                if index + 1 >= len(args):
                    self.errorWrite(
                        f"env: option requires an argument -- '{arg.lstrip('-')}'\n"
                    )
                    self.exit(125)
                    return
                unset.append(args[index + 1])
                index += 2
                continue
            if arg.startswith("--unset="):
                unset.append(arg[len("--unset=") :])
                index += 1
                continue
            if arg.startswith("-u") and len(arg) > 2:
                unset.append(arg[2:])
                index += 1
                continue
            if arg.startswith("-") and arg != "-":
                if arg.startswith("--"):
                    self.errorWrite(f"env: unrecognized option '{arg}'\n")
                else:
                    self.errorWrite(f"env: invalid option -- '{arg[1]}'\n")
                self.errorWrite("Try 'env --help' for more information.\n")
                self.exit(125)
                return
            break

        # env shows only exported variables, not plain shell variables
        if ignore:
            environ: dict[str, str] = {}
        else:
            environ = {
                name: self.environ[name]
                for name in self.environ
                if name in self.exported
            }
        for name in unset:
            environ.pop(name, None)

        while index < len(args):
            match = ASSIGNMENT.match(args[index])
            if match is None:
                break
            environ[match.group(1)] = match.group(2)
            index += 1

        command = args[index:]
        if not command:
            separator = "\0" if null else "\n"
            for name, value in environ.items():
                self.write(f"{name}={value}{separator}")
            self.exit()
            return

        if null:
            self.errorWrite("env: cannot specify --null (-0) with command\n")
            self.exit(125)
            return

        # The command inherits the modified environment. Replacing our own
        # environ/exported (rather than the shell's) keeps the change local
        # to this env invocation: the child reads them from the cmdstack.
        self.environ = environ
        self.exported = set(environ)

        path = environ.get(
            "PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
        )
        cmdclass = self.protocol.getCommand(command[0], path.split(":"), self.cwd)
        if cmdclass is None:
            self.errorWrite(f"env: '{command[0]}': No such file or directory\n")
            self.exit(127)
            return

        pp = PipeProtocol(
            self.protocol,
            cmdclass,
            command[1:],
            self.input_data,
            self.pp.targets,
            cwd=self.cwd,
            user=self.user,
        )
        pp.stdin_from_pipe = self.pp.stdin_from_pipe
        pp.argv0 = command[0]
        self.protocol.call_command(pp, cmdclass, *command[1:])

    def resume(self) -> None:
        # The command we ran has exited; report its status as our own.
        self.exit(self.last_exit_code)


commands["/usr/bin/env"] = Command_env
commands["env"] = Command_env
