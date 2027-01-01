# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import posixpath
import stat
from typing import Any

from cowrie.shell import fs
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

TRY_HELP = "Try 'env --help' for more information.\n"
EXEC_BITS = stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH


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
            if arg == "--ignore-environment":
                ignore = True
                index += 1
                continue
            if arg == "--null":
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
            if arg == "--unset":
                if index + 1 >= len(args):
                    self.errorWrite(
                        f"env: option '--unset' requires an argument\n{TRY_HELP}"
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
            if arg.startswith("--"):
                self.errorWrite(f"env: unrecognized option '{arg}'\n{TRY_HELP}")
                self.exit(125)
                return
            if arg.startswith("-") and len(arg) > 1:
                pos = 1
                while pos < len(arg):
                    ch = arg[pos]
                    if ch == "i":
                        ignore = True
                    elif ch == "0":
                        null = True
                    elif ch == "u":
                        if pos + 1 < len(arg):
                            unset.append(arg[pos + 1 :])
                            break
                        if index + 1 >= len(args):
                            self.errorWrite(
                                f"env: option requires an argument -- 'u'\n{TRY_HELP}"
                            )
                            self.exit(125)
                            return
                        unset.append(args[index + 1])
                        index += 1
                        break
                    else:
                        self.errorWrite(f"env: invalid option -- '{ch}'\n{TRY_HELP}")
                        self.exit(125)
                        return
                    pos += 1
                index += 1
                continue
            break

        for name in unset:
            if not name or "=" in name:
                self.errorWrite(f"env: cannot unset '{name}': Invalid argument\n")
                self.exit(125)
                return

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
            name, sep, value = args[index].partition("=")
            if not (name and sep):
                break
            environ[name] = value
            index += 1

        command = args[index:]
        if not command:
            separator = "\0" if null else "\n"
            for name, value in environ.items():
                self.write(f"{name}={value}{separator}")
            self.exit()
            return

        if null:
            self.errorWrite(f"env: cannot specify --null (-0) with command\n{TRY_HELP}")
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
        cmdclass, error, status = self._resolve_external(command[0], path)
        if cmdclass is None:
            self.errorWrite(error)
            self.exit(status)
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

    def _resolve_external(self, cmd: str, path_env: str) -> tuple[Any | None, str, int]:
        """Resolve ``cmd`` as an external executable on PATH or by path,
        never as a shell builtin."""
        if not cmd:
            return None, "env: '': No such file or directory\n", 127
        if "/" in cmd:
            resolved = self.fs.resolve_path(cmd, self.cwd)
            node = self.fs.getfile(resolved)
            if node is None:
                return None, f"env: '{cmd}': No such file or directory\n", 127
            if node[fs.A_TYPE] != fs.T_FILE or not (node[fs.A_MODE] & EXEC_BITS):
                return None, f"env: '{cmd}': Permission denied\n", 126
            return self._load_executable(resolved, cmd), "", 0

        permission_denied = False
        dirs = path_env.split(":") if path_env else []
        for directory in dirs:
            base = self.fs.resolve_path(directory or ".", self.cwd)
            candidate = posixpath.join(base, cmd)
            node = self.fs.getfile(candidate)
            if node is None:
                continue
            if node[fs.A_TYPE] != fs.T_FILE or not (node[fs.A_MODE] & EXEC_BITS):
                permission_denied = True
                continue
            return self._load_executable(candidate, candidate), "", 0

        if permission_denied:
            return None, f"env: '{cmd}': Permission denied\n", 126
        return None, f"env: '{cmd}': No such file or directory\n", 127

    def _load_executable(self, path: str, display_name: str) -> Any:
        output = self.protocol._text_command_output(path)
        if output is not None:
            return self.protocol.txtcmd(output)
        emulation = self.protocol._emulation(path)
        if emulation is not None:
            return emulation
        return self.protocol.scriptcmd(path, display_name)

    def resume(self) -> None:
        # The command we ran has exited; report its status as our own.
        self.exit(self.last_exit_code)


commands["/usr/bin/env"] = Command_env
commands["env"] = Command_env
