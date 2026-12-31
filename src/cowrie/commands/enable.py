# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

"""
The bash builtin ``enable``: lists the builtins of the shell.
"""

from __future__ import annotations

from cowrie.shell.command import HoneyPotCommand

commands = {}

# What `enable` prints in bash 5.2 (Debian 12), in its order.
BUILTINS = (
    ". : [ alias bg bind break builtin caller cd command compgen complete "
    "compopt continue declare dirs disown echo enable eval exec exit export "
    "false fc fg getopts hash help history jobs kill let local logout mapfile "
    "popd printf pushd pwd read readarray readonly return set shift shopt "
    "source suspend test times trap true type typeset ulimit umask unalias "
    "unset wait"
).split()


def split_arguments(args: list[str]) -> tuple[str, list[str]]:
    """The option letters and the names of a call. The names begin at the
    first argument that is no option, or after ``--``."""
    options = ""
    for position, arg in enumerate(args):
        if arg == "--":
            return options, args[position + 1 :]
        if not arg.startswith("-") or arg == "-":
            return options, args[position:]
        options += arg[1:]
    return options, []


class Command_enable(HoneyPotCommand):
    """``enable [-a] [-dnps] [-f filename] [name ...]``.

    Without a name it lists every builtin as ``enable <name>``. A name that
    is a builtin is accepted and nothing changes: no builtin is ever switched
    off here, so ``-n`` alone lists none. Any other name is refused.
    """

    def call(self) -> None:
        prefix = f"{self.shell.error_prefix()}enable: "
        options, names = split_arguments(self.args)
        unknown = [letter for letter in options if letter not in "adnpsf"]
        if unknown:
            self.errorWrite(
                f"{prefix}-{unknown[0]}: invalid option\n"
                "enable: usage: enable [-a] [-dnps] [-f filename] [name ...]\n"
            )
            self.exit_code = 2
            return

        if not names:
            if "n" not in options or "a" in options:
                self.write("".join(f"enable {name}\n" for name in BUILTINS))
            return
        for name in names:
            if name not in BUILTINS:
                self.errorWrite(f"{prefix}{name}: not a shell builtin\n")
                self.exit_code = 1


commands["enable"] = Command_enable
