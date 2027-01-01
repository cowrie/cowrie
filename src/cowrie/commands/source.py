# SPDX-FileCopyrightText: 2026 Thomas Frey
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: The bash builtins that run text in the current shell: "." and
# ABOUTME: "source" read it from a file, "eval" takes it from its arguments.

from __future__ import annotations

from cowrie.shell.command import HoneyPotCommand
from cowrie.shell.fs import FileNotFound
from cowrie.shell.script import is_executable_binary

commands: dict[str, type[HoneyPotCommand]] = {}


class Command_source(HoneyPotCommand):
    """``. file [arguments]`` -- run the file's commands in this shell."""

    def call(self) -> None:
        name = self.pp.argv0 or "."
        prefix = self.shell.error_prefix()
        args = self.args[1:] if self.args[:1] == ["--"] else self.args
        if not args:
            self.errorWrite(
                f"{prefix}{name}: filename argument required\n"
                f"{name}: usage: {name} filename [arguments]\n"
            )
            self.exit_code = 2
            return
        filename, *params = args
        path = self.find_file(filename)
        if self.fs.isdir(path):
            self.errorWrite(f"{prefix}{name}: {filename}: is a directory\n")
            self.exit_code = 1
            return
        try:
            contents = self.fs.file_contents(path)
        except (FileNotFound, FileNotFoundError):
            self.errorWrite(f"{prefix}{filename}: No such file or directory\n")
            self.exit_code = 1
            return
        if is_executable_binary(contents):
            self.errorWrite(f"{prefix}{name}: {filename}: cannot execute binary file\n")
            self.exit_code = 126
            return
        if not self.shell.may_nest():
            self.errorWrite(
                f"{prefix}{name}: {filename}: maximum source nesting level exceeded\n"
            )
            self.exit_code = 1
            return
        text = contents.decode("utf-8", errors="replace")
        self.protocol.events.dispatch(
            "cowrie.command.input", "CMD: %(input)s", input=text
        )
        fds = self.pp.output_fds()
        self.shell.run_in_place(
            text,
            file=filename,
            args=params,
            fds=fds if fds != self.shell.fds else None,
        )

    def find_file(self, filename: str) -> str:
        """The path of ``filename``: a name without a slash is looked up in
        PATH first and then in the working directory, as bash does."""
        if "/" not in filename:
            for directory in self.environ.get("PATH", "").split(":"):
                path: str = self.fs.resolve_path(f"{directory}/{filename}", self.cwd)
                if directory and self.fs.isfile(path):
                    return path
        path = self.fs.resolve_path(filename, self.cwd)
        return path


commands["."] = Command_source
commands["source"] = Command_source


class Command_eval(HoneyPotCommand):
    """``eval [arguments]`` -- join the arguments and run them in this shell."""

    def call(self) -> None:
        text = " ".join(self.args[1:] if self.args[:1] == ["--"] else self.args)
        if not text.strip():
            return
        self.protocol.events.dispatch(
            "cowrie.command.input", "CMD: %(input)s", input=text
        )
        fds = self.pp.output_fds()
        self.shell.run_in_place(text, fds=fds if fds != self.shell.fds else None)


commands["eval"] = Command_eval
