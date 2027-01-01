# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The sudo command: parses the options of sudo 1.9.13p3 (Debian 12),
# ABOUTME: lists privileges, and runs the given command in its own place.

from __future__ import annotations

import getopt
import stat

from cowrie.shell import fs
from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.pipe import PipeProtocol

commands = {}

USAGE = """usage: sudo -h | -K | -k | -V
usage: sudo -v [-ABkNnS] [-g group] [-h host] [-p prompt] [-u user]
usage: sudo -l [-ABkNnS] [-g group] [-h host] [-p prompt] [-U user] [-u user]
            [command [arg ...]]
usage: sudo [-ABbEHkNnPS] [-r role] [-t type] [-C num] [-D directory] [-g
            group] [-h host] [-p prompt] [-R directory] [-T timeout] [-u user]
            [VAR=value] [-i | -s] [command [arg ...]]
usage: sudo -e [-ABkNnS] [-r role] [-t type] [-C num] [-D directory] [-g group]
            [-h host] [-p prompt] [-R directory] [-T timeout] [-u user] file ...
"""

HELP = f"""sudo - execute a command as another user

{USAGE}
Options:
  -A, --askpass                 use a helper program for password prompting
  -b, --background              run command in the background
  -B, --bell                    ring bell when prompting
  -C, --close-from=num          close all file descriptors >= num
  -D, --chdir=directory         change the working directory before running
                                command
  -E, --preserve-env            preserve user environment when running command
      --preserve-env=list       preserve specific environment variables
  -e, --edit                    edit files instead of running a command
  -g, --group=group             run command as the specified group name or ID
  -H, --set-home                set HOME variable to target user's home dir
  -h, --help                    display help message and exit
  -h, --host=host               run command on host (if supported by plugin)
  -i, --login                   run login shell as the target user; a command
                                may also be specified
  -K, --remove-timestamp        remove timestamp file completely
  -k, --reset-timestamp         invalidate timestamp file
  -l, --list                    list user's privileges or check a specific
                                command; use twice for longer format
  -n, --non-interactive         non-interactive mode, no prompts are used
  -P, --preserve-groups         preserve group vector instead of setting to
                                target's
  -p, --prompt=prompt           use the specified password prompt
  -R, --chroot=directory        change the root directory before running command
  -r, --role=role               create SELinux security context with specified
                                role
  -S, --stdin                   read password from standard input
  -s, --shell                   run shell as the target user; a command may
                                also be specified
  -t, --type=type               create SELinux security context with specified
                                type
  -T, --command-timeout=timeout terminate command after the specified time limit
  -U, --other-user=user         in list mode, display privileges for user
  -u, --user=user               run command (or edit file) as specified user
                                name or ID
  -V, --version                 display version information and exit
  -v, --validate                update user's timestamp without running a
                                command
  --                            stop processing command line arguments
"""

VERSION = """Sudo version 1.9.13p3
Sudoers policy plugin version 1.9.13p3
Sudoers file grammar version 50
Sudoers I/O plugin version 1.9.13p3
Sudoers audit plugin version 1.9.13p3
"""

SHORT_OPTIONS = "ABbC:D:Eeg:HhiKklNnPp:R:r:SsT:t:U:u:Vv"

# Long options and the short option each one stands for.
LONG_OPTIONS = {
    "askpass": "-A",
    "background": "-b",
    "bell": "-B",
    "close-from=": "-C",
    "chdir=": "-D",
    "preserve-env": "-E",
    "edit": "-e",
    "group=": "-g",
    "set-home": "-H",
    "help": "-h",
    "host=": "--host",
    "login": "-i",
    "remove-timestamp": "-K",
    "reset-timestamp": "-k",
    "list": "-l",
    "no-update": "-N",
    "non-interactive": "-n",
    "preserve-groups": "-P",
    "prompt=": "-p",
    "chroot=": "-R",
    "role=": "-r",
    "stdin": "-S",
    "shell": "-s",
    "command-timeout=": "-T",
    "type=": "-t",
    "other-user=": "-U",
    "user=": "-u",
    "version": "-V",
    "validate": "-v",
}
SHORT_NAMES = {f"--{name.rstrip('=')}": short for name, short in LONG_OPTIONS.items()}

# Only one of these mode options may be given in a single invocation.
MODES = {"-e", "-h", "-i", "-K", "-l", "-s", "-V", "-v"}

# The options that change the timestamp when no command is given, and what may
# go with them. With any other option sudo prints its usage.
TIMESTAMP_OPTIONS = {
    "-K": {"-K", "-S"},
    "-k": {"-k", "-S"},
    "-v": {"-v", "-A", "-B", "-g", "-k", "-N", "-n", "-p", "-S", "-u"},
}


class Command_sudo(HoneyPotCommand):
    consumes_stdin = True

    def start(self) -> None:
        try:
            options, operands = self.parse()
        except getopt.GetoptError as err:
            self.usage_error(self.describe(err))
            return

        names = [name for name, _value in options]
        modes = MODES.intersection(names)
        if len(modes) > 1:
            self.usage_error(
                "Only one of the -e, -h, -i, -K, -l, -s, -v or -V options "
                "may be specified"
            )
        elif "-h" in modes:
            self.write(HELP)
            self.exit()
        elif "-V" in modes:
            self.write(VERSION)
            self.exit()
        elif "-l" in modes:
            if operands:
                self.list_command(operands)
            else:
                username = dict(options).get("-U", self.user["username"])
                self.list_privileges(username, long_format=names.count("-l") > 1)
        elif not operands and self.only_timestamp(names):
            # The cached credentials are updated or dropped without a word.
            self.exit()
        elif (modes - {"-i", "-s"}) or not operands:
            self.usage_error()
        else:
            self.run_command(operands)

    def only_timestamp(self, names: list[str]) -> bool:
        """Whether the options ask for nothing but a change of the timestamp."""
        return any(
            mode in names and allowed.issuperset(names)
            for mode, allowed in TIMESTAMP_OPTIONS.items()
        )

    def parse(self) -> tuple[list[tuple[str, str]], list[str]]:
        """
        The options, by their short names, and the command with its arguments.

        Options end at `--` or at the command, whose own options are not sudo's,
        while VAR=value settings may stand before and between sudo's options.
        """
        options: list[tuple[str, str]] = []
        operands = list(self.args)
        long_options = list(LONG_OPTIONS)
        while True:
            found, rest = getopt.getopt(operands, SHORT_OPTIONS, long_options)
            options += [(SHORT_NAMES.get(name, name), value) for name, value in found]
            consumed = len(operands) - len(rest)
            if self._stopped_at_double_dash(operands[:consumed], found, long_options):
                return options, rest
            if not rest or not self.is_setting(rest[0]):
                return options, rest
            operands = rest[1:]

    @staticmethod
    def _stopped_at_double_dash(
        prefix: list[str],
        found: list[tuple[str, str]],
        long_options: list[str],
    ) -> bool:
        """Whether getopt ended because of a `--` separator rather than a
        non-option argument or a `--` consumed as an option's argument."""
        if not prefix or prefix[-1] != "--":
            return False
        try:
            without_marker, leftover = getopt.getopt(
                prefix[:-1], SHORT_OPTIONS, long_options
            )
        except getopt.GetoptError:
            return False
        return not leftover and without_marker == found

    def is_setting(self, arg: str) -> bool:
        """Whether an argument is a VAR=value setting and not a command."""
        name, equals, _value = arg.partition("=")
        return bool(name and equals) and "/" not in name

    def describe(self, err: getopt.GetoptError) -> str:
        """The wording of GNU getopt_long for an option it rejects."""
        long_option = err.msg.startswith("option --")
        if err.msg.endswith("requires argument"):
            if long_option:
                return f"option '--{err.opt}' requires an argument"
            return f"option requires an argument -- '{err.opt}'"
        if err.msg.endswith("must not have an argument"):
            return f"option '--{err.opt}' doesn't allow an argument"
        if "not a unique prefix" in err.msg:
            return f"option '--{err.opt}' is ambiguous"
        if long_option:
            return f"unrecognized option '--{err.opt}'"
        return f"invalid option -- '{err.opt}'"

    def usage_error(self, message: str = "") -> None:
        if message:
            self.errorWrite(f"sudo: {message}\n")
        self.errorWrite(USAGE)
        self.exit(1)

    def not_found(self, cmd: str) -> None:
        self.errorWrite(f"sudo: {cmd}: command not found\n")
        self.exit(1)

    def list_privileges(self, username: str, long_format: bool) -> None:
        """
        What the user may run: anything, as sudo here never refuses a command.
        """
        hostname = self.protocol.hostname
        self.write(
            f"Matching Defaults entries for {username} on {hostname}:\n"
            "    env_reset, mail_badpass,\n"
            "    secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin"
            "\\:/usr/bin\\:/sbin\\:/bin,\n"
            "    use_pty\n"
            "\n"
            f"User {username} may run the following commands on {hostname}:\n"
        )
        if long_format:
            self.write(
                "\n"
                "Sudoers entry:\n"
                "    RunAsUsers: ALL\n"
                "    RunAsGroups: ALL\n"
                "    Commands:\n"
                "\tALL\n"
            )
        else:
            self.write("    (ALL : ALL) ALL\n")
        self.exit()

    def list_command(self, operands: list[str]) -> None:
        """Print the command line that would run, with the command's path."""
        path = self.find(operands[0])
        if path is None:
            self.not_found(operands[0])
            return
        self.write(" ".join([path, *operands[1:]]) + "\n")
        self.exit()

    def _is_executable_file(self, path: str) -> bool:
        node = self.fs.getfile(path)
        if node is None or node[fs.A_TYPE] != fs.T_FILE:
            return False
        return bool(node[fs.A_MODE] & (stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH))

    def find(self, cmd: str) -> str | None:
        """The path of an executable command as typed, or its first match on PATH."""
        if "/" in cmd:
            return (
                cmd
                if self._is_executable_file(self.fs.resolve_path(cmd, self.cwd))
                else None
            )
        for directory in self.environ.get("PATH", "").split(":"):
            path = f"{directory}/{cmd}"
            if directory and self._is_executable_file(
                self.fs.resolve_path(path, self.cwd)
            ):
                return path
        return None

    def run_command(self, operands: list[str]) -> None:
        cmd, *args = operands
        cmdclass = self.protocol.getCommand(
            cmd, self.environ.get("PATH", "").split(":"), self.cwd
        )
        if not cmdclass:
            self.not_found(cmd)
            return
        # sudo execs the command in its own place, with sudo's stdin,
        # stdout and redirections.
        pp = PipeProtocol(
            self.protocol,
            cmdclass,
            args,
            self.input_data,
            self.pp.targets,
            cwd=self.cwd,
            user=self.user,
        )
        pp.stdin_from_pipe = self.pp.stdin_from_pipe
        self.exec_command(pp, cmdclass, *args)


commands["sudo"] = Command_sudo
