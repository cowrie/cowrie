# SPDX-FileCopyrightText: 2009-2014 Upi Tamminen <desaster@gmail.com>
# SPDX-FileCopyrightText: 2014-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations

import functools
import hashlib
import random
import re
import socket
import time
import uuid
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar

from twisted.conch import recvline
from twisted.conch.insults import insults
from twisted.internet.protocol import connectionDone
from twisted.logger import Logger
from twisted.protocols.policies import TimeoutMixin

import cowrie.commands
from cowrie.core.config import CowrieConfig
from cowrie.core.resources import list_data_files, read_data_bytes
from cowrie.shell import command, honeypot, procfs
from cowrie.shell.fs import FileNotFound
from cowrie.shell.script import is_native_elf, run_script_file

if TYPE_CHECKING:
    from twisted.python import failure

    from cowrie.core.events import EventLog


@functools.cache
def boot_offset() -> float:
    """Seconds between the emulated machine's boot and cowrie's start, from
    [honeypot] boot_offset. Unset, it is chosen once per process between one
    and ninety days, so a restarted honeypot does not report seconds of
    uptime and installs do not share one value."""
    configured = CowrieConfig.getint("honeypot", "boot_offset", fallback=-1)
    if configured >= 0:
        return float(configured)
    return float(random.randint(86400, 90 * 86400))


@functools.cache
def machine_id() -> bytes:
    """/etc/machine-id: the 32 hex digits that name one installed system, from
    [honeypot] machine_id. Unset, they are derived from the hostname and
    the sensor UUID cowrie keeps in state_path: the value survives a restart,
    and a client that knows only the hostname cannot compute it. Like
    systemd's, it is a version 4 UUID."""
    configured = CowrieConfig.get("honeypot", "machine_id", fallback="")
    configured = configured.strip().lower()
    if re.fullmatch(r"[0-9a-f]{32}", configured):
        return configured.encode() + b"\n"
    hostname = CowrieConfig.get("honeypot", "hostname", fallback="svr04")
    sensor = CowrieConfig.get("honeypot", "uuid", fallback="")
    digest = hashlib.sha256(f"machine-id:{sensor}:{hostname}".encode()).digest()
    return uuid.UUID(bytes=digest[:16], version=4).hex.encode() + b"\n"


@functools.cache
def bundled_text_commands() -> list[str]:
    """Paths, relative to /, of the bundled commands that print canned
    output."""
    return list_data_files("txtcmds")


class HoneyPotBaseProtocol(insults.TerminalProtocol, TimeoutMixin):
    """
    Base protocol for interactive and non-interactive use
    """

    _log = Logger()

    # The session's event emitter, set from the transport in connectionMade.
    events: EventLog

    # True once end_process() has run. Class-level so it holds even for
    # instances created without __init__ (tests).
    _process_ended: bool = False

    commands: ClassVar[dict[str, type[command.HoneyPotCommand]]] = {}
    for c in cowrie.commands.command_modules:
        try:
            module = import_module(f"cowrie.commands.{c}")
            commands.update(module.commands)
        except ImportError:
            _log.failure("Failed to import command {cmd}", cmd=c)

    def __init__(self, avatar):
        self.user = avatar
        self.environ = avatar.environ
        self.hostname: str = self.user.server.hostname
        self.fs = self.user.server.fs
        # The stdio wiring being handed to the command now starting, which the
        # command keeps as its own (HoneyPotCommand.pp). It stays set to the
        # most recently started command's afterwards, which is what a capture
        # shell reads to collect a command's captured output. Only ever one at
        # a time: commands run strictly in sequence.
        self.pp = None
        self.logintime: float
        self.realClientIP: str
        self.realClientPort: int
        self.kippoIP: str
        self.kippoIPv6: str = ""
        self.clientIP: str
        self.sessionno: int
        self.factory = None

        self.data = None
        self.password_input = False
        self.cmdstack = []
        # The session's sshd process, the parent of the login shell, and the
        # last process ID handed out. Each new shell takes the next one, so $$
        # grows the way PIDs do on a busy host. Both belong to the connection:
        # its channels have the same sshd process and go on counting where
        # the channel before them stopped.
        server = self.user.server
        if getattr(server, "login_pid", None) is None:
            first = random.randint(2000, 30000)  # NOSONAR - a simulated PID
            server.login_pid = server.last_pid = first
        self.login_pid: int = server.login_pid
        self.last_pid: int = server.last_pid

    def next_pid(self) -> int:
        """Allocate a process ID for a new process in this session."""
        self.last_pid += random.randint(1, 8)
        if self.user is not None:
            self.user.server.last_pid = self.last_pid
        return self.last_pid

    def getProtoTransport(self):
        """
        Due to protocol nesting differences, we need provide how we grab
        the proper transport to access underlying SSH information. Meant to be
        overridden for other protocols.
        """
        return self.terminal.transport.session.conn.transport

    def connectionMade(self) -> None:
        pt = self.getProtoTransport()

        self.factory = pt.factory
        # The session's event emitter, owned by the transport. Kept across
        # connectionLost so a command's deferred callback that outlives the
        # session (a download completing after disconnect) can still emit an
        # attributed, late-flagged event.
        self.events = pt.events
        self.sessionno = pt.transport.sessionno
        self.realClientIP = pt.transport.getPeer().host
        self.realClientPort = pt.transport.getPeer().port
        self.logintime = time.time()

        self.events.dispatch("cowrie.session.params", "", arch=self.user.server.arch)
        self.fs.generated_files["/proc/uptime"] = self.proc_uptime
        self.fs.generated_files["/proc/self/stat"] = functools.partial(
            procfs.self_stat, self
        )
        self.fs.generated_files["/proc/self/status"] = functools.partial(
            procfs.self_status, self
        )
        self.fs.generated_files["/proc/self/cmdline"] = functools.partial(
            procfs.self_cmdline, self
        )
        self.fs.generated_files["/proc/self/comm"] = functools.partial(
            procfs.self_comm, self
        )
        # /proc/mounts and /etc/mtab are links to /proc/self/mounts on a real
        # machine; all three are the same list.
        for path in ("/proc/mounts", "/proc/self/mounts", "/etc/mtab"):
            self.fs.generated_files[path] = functools.partial(procfs.mounts, self)

        self.fs.generated_files["/proc/1/comm"] = functools.partial(
            procfs.init_comm, self
        )
        self.fs.generated_files["/etc/machine-id"] = machine_id
        # /proc/net is a link to /proc/self/net on a real machine.
        for path in ("/proc/net/tcp", "/proc/self/net/tcp"):
            self.fs.generated_files[path] = functools.partial(procfs.net_tcp, self)

        idle_timeout = CowrieConfig.getint("honeypot", "idle_timeout", fallback=180)
        self.setTimeout(idle_timeout)

        # Source IP of client in user visible reports (can be fake or real)
        self.clientIP = CowrieConfig.get(
            "honeypot", "fake_addr", fallback=self.realClientIP
        )

        # Source IP of server in user visible reports (can be fake or real)
        if CowrieConfig.has_option("honeypot", "internet_facing_ip"):
            self.kippoIP = CowrieConfig.get("honeypot", "internet_facing_ip")
        else:
            try:
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.connect(("8.8.8.8", 80))
                    self.kippoIP = s.getsockname()[0]
            except Exception:
                self.kippoIP = "192.168.0.1"

        # IPv6 GUA of server in user visible reports (can be fake or real)
        if CowrieConfig.has_option("honeypot", "internet_facing_ipv6"):
            self.kippoIPv6 = CowrieConfig.get("honeypot", "internet_facing_ipv6")
        else:
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
                    s.connect(
                        ("2001:4860:4860::8888", 80)
                    )  # NOSONAR - probe target to detect host GUA, not a secret
                    addr = s.getsockname()[0]
                    # Only use GUA, not link-local
                    self.kippoIPv6 = addr if not addr.lower().startswith("fe80") else ""
            except Exception:
                self.kippoIPv6 = ""

    def end_process(self, code: int) -> None:
        """
        End the session's process with exit status ``code``, once.

        Every path that ends the process comes through here: the exec queue
        draining, ``exit``, ``exec``, EOF, a command finishing with no shell
        left, and the idle timeout. Only the first call reaches the channel.
        A later one would report a second, possibly different, exit status:
        a channel EOF that arrives after an exec command already finished
        reaches the finished shell still on the cmdstack, and input queued
        behind ``exit`` is still read before a telnet connection closes.
        """
        if self._process_ended:
            return
        self._process_ended = True
        terminal = self.terminal
        if terminal is None or terminal.transport is None:
            # The client already disconnected: there is no channel to tell.
            return
        terminal.transport.processEnded(command.process_status(code))

    def end_over_limit(self, limit: str) -> None:
        """End the session's process because the connection used up the
        allowance named ``limit``, with the status of a killed process."""
        if not self._process_ended:
            self._log.info(
                "Session {limit} limit reached, closing session", limit=limit
            )
        self.end_process(137)

    def end_if_over_limit(self) -> bool:
        """End the session's process if the connection has used up its CPU
        or expansion allowance, and return whether it did. Called wherever
        the shell may spend CPU time without a command running in between,
        so a session over its allowance stops at the next such point."""
        server = self.user.server
        if server.cpu.spent():
            self.end_over_limit("CPU")
            return True
        if server.expansion.spent():
            self.end_over_limit("expansion")
            return True
        return False

    def timeoutConnection(self) -> None:
        """
        this logs out when connection times out
        """
        self.end_process(1)

    def connectionLost(self, reason: failure.Failure = connectionDone) -> None:
        """
        Called when the connection is shut down.
        Clear any circular references here, and any external references to
        this Protocol. The connection has been closed.
        """
        self.setTimeout(None)
        insults.TerminalProtocol.connectionLost(self, reason)
        self.terminal = None  # (this should be done by super above)
        for cmd in self.cmdstack:
            if isinstance(cmd, command.HoneyPotCommand):
                cmd.connectionLost()
        self.cmdstack = []
        self.fs = None
        self.pp = None
        self.user = None
        self.environ = None

    def txtcmd(self, txt: bytes) -> object:
        class Command_txtcmd(command.HoneyPotCommand):
            def call(self):
                self.writeBytes(txt)

        return Command_txtcmd

    def scriptcmd(self, path: str, name: str) -> object:
        """Return a command class that executes a shell script from the virtual filesystem."""

        class Command_scriptcmd(command.HoneyPotCommand):
            def call(self):
                # Running ./file or /path/file: the kernel rejects a binary with
                # ENOEXEC ("cannot execute binary file"); a shell script is run
                # through the parser (the shebang is parsed as a comment).
                prefix = self.shell.error_prefix()
                # exec() refuses a file without an applicable execute bit
                # (EACCES) before it looks at the contents.
                if not self.fs.is_executable(path, self.user["uid"], self.user["gid"]):
                    self.errorWrite(f"{prefix}{name}: Permission denied\n")
                    self.exit_code = 126
                    return
                # A program built for this machine starts. What it would print
                # is unknown, so it prints nothing and succeeds; the kernel's
                # ENOEXEC is for programs built for another machine.
                try:
                    contents = self.fs.file_contents(path)
                except (FileNotFound, FileNotFoundError):
                    contents = b""
                platform = CowrieConfig.get(
                    "shell", "hardware_platform", fallback="x86_64"
                )
                if is_native_elf(contents, platform):
                    self._log.info("Not running native program {path}", path=path)
                    return
                run_script_file(
                    self,
                    path,
                    name=name,
                    args=self.args,
                    not_found_message=f"{prefix}{name}: No such file or directory\n",
                    binary_message=(
                        f"{prefix}{name}: cannot execute binary file: "
                        "Exec format error\n"
                    ),
                )

        return Command_scriptcmd

    def isCommand(self, cmd):
        """
        Check if cmd (the argument of a command) is a command, too.
        """
        return True if cmd in self.commands else False

    def getCommand(self, cmd, paths, cwd):
        if not cmd.strip():
            return None
        path = None
        if cmd in self.commands:
            return self.commands[cmd]
        if "/" in cmd:
            path = self.fs.resolve_path(cmd, cwd)
            if not self.fs.exists(path):
                return None
        else:
            for i in [f"{self.fs.resolve_path(x, cwd)}/{cmd}" for x in paths if x]:
                if self.fs.exists(i):
                    path = i
                    break

        if path is None:
            return None

        output = self._text_command_output(path)
        if output is not None:
            return self.txtcmd(output)

        emulation = self._emulation(path)
        if emulation is not None:
            return emulation

        if self.fs.isfile(path):
            # bash names a command typed with a slash as typed, and one found
            # through PATH by its full path.
            return self.scriptcmd(path, cmd if "/" in cmd else path)

        self._log.info("Can't find command {cmd}", cmd=cmd)
        return None

    def _same_file(self, a: str, b: str) -> bool:
        """Whether two paths reach one node of the fake filesystem, as
        /bin/cat and /usr/bin/cat do through the /bin -> usr/bin symlink."""
        node = self.fs.getfile(a)
        return node is not None and node is self.fs.getfile(b)

    def _emulation(self, path: str) -> type[command.HoneyPotCommand] | None:
        """The emulated command registered under any path to this file."""
        if path in self.commands:
            return self.commands[path]
        name = path.rsplit("/", 1)[-1]
        for key, emulation in self.commands.items():
            if (
                key.startswith("/")
                and key.rsplit("/", 1)[-1] == name
                and self._same_file(key, path)
            ):
                return emulation
        return None

    def _text_command_output(self, path: str) -> bytes | None:
        """The canned output stored for any path to this file: the operator's
        txtcmds_path first, then the bundled txtcmds."""
        name = path.rsplit("/", 1)[-1]
        # A directory such as `/` has no name to match; the caller reports
        # "Is a directory".
        if not name:
            return None
        txtcmds_path = CowrieConfig.get("honeypot", "txtcmds_path", fallback="")
        if txtcmds_path:
            root = Path(txtcmds_path)
            exact = root / path.lstrip("/")
            if exact.is_file():
                return exact.read_bytes()
            if root.is_dir():
                for candidate in sorted(root.rglob("*")):
                    if (
                        candidate.name == name
                        and candidate.is_file()
                        and self._same_file(
                            "/" + candidate.relative_to(root).as_posix(), path
                        )
                    ):
                        return candidate.read_bytes()
        for relpath in bundled_text_commands():
            if relpath.rsplit("/", 1)[-1] == name and self._same_file(
                "/" + relpath, path
            ):
                return read_data_bytes("txtcmds", *relpath.split("/"))
        return None

    def lineReceived(self, line: bytes) -> None:
        """
        IMPORTANT
        Before this, all data is 'bytes'. Here it converts to 'string' and
        commands work with string rather than bytes.

        Invalid UTF-8 (binary piped or pasted into the shell) becomes
        replacement characters: the line must not raise out of the protocol
        and kill the session.
        """
        string = line.decode("utf8", errors="replace")

        if self.cmdstack:
            self.cmdstack[-1].lineReceived(string)
        else:
            self._log.info("discarding input {input}", input=string)
            self.end_process(0)

    def call_command(self, pp, cmd, *args):
        """Run a command with the stdio wiring ``pp``. A command that runs
        another synchronously during ``start()`` (``su -c``, ``sh -c``, a
        nested shell, busybox) reaches back here and executes it inline.

        A connection that has used up its CPU or expansion allowance is
        ended instead, as a process over a resource limit is killed. The
        command does not start, so the line it belongs to stops there."""
        if self.end_if_over_limit():
            return
        self.pp = pp
        obj = cmd(self, *args)
        obj.set_input_data(pp.input_data)
        self.cmdstack.append(obj)
        obj.start()

        # Mirror ProcessProtocol.transport.closeStdin(): if the command parked
        # waiting for stdin but nothing will ever write to it, signal EOF so it
        # terminates instead of leaking on the cmdstack. Stdin is left open when
        # a live source will deliver its own EOF later: an interactive terminal,
        # or the SSH exec channel feeding the top-level command (e.g. `scp -t`,
        # whose pushed bytes arrive after the command has started). A piped
        # command reads buffered output, so it gets EOF here.
        if self.cmdstack and self.cmdstack[-1] is obj:
            parent = self.cmdstack[-2] if len(self.cmdstack) >= 2 else None
            # A child shell that inherits its parent's stdin (a pipeline's
            # first stage, a "(...)" group) is looked through to the shell
            # that owns the stdin.
            while parent is not None and getattr(parent, "inherits_stdin", False):
                index = self.cmdstack.index(parent)
                parent = self.cmdstack[index - 1] if index > 0 else None
            live_stdin = (
                not getattr(pp, "stdin_from_pipe", False)
                and parent is not None
                and (
                    getattr(parent, "interactive", False)
                    or (
                        isinstance(self, HoneyPotExecProtocol)
                        and parent is self.cmdstack[0]
                    )
                )
            )
            if not live_stdin:
                obj.eofReceived()

    def boot_time(self) -> float:
        """When the emulated machine booted: boot_offset before cowrie
        started."""
        return float(self.getProtoTransport().factory.starttime) - boot_offset()

    def uptime(self):
        """
        Uptime
        """
        return time.time() - self.boot_time()

    def proc_uptime(self) -> bytes:
        """/proc/uptime: seconds since boot, and idle seconds summed over the
        CPUs listed in /proc/cpuinfo, as a lightly loaded machine reports."""
        uptime = self.uptime()
        cpus = procfs.cpu_count(self.fs)
        return f"{uptime:.2f} {uptime * cpus * 0.97:.2f}\n".encode()

    def eofReceived(self) -> None:
        """
        EOF on stdin, from a terminal CTRL-D or a closed SSH channel. Deliver it
        to the command currently reading stdin; with no command running the
        shell handles it (logout). If the cmdstack is gone, end the session.
        """
        if self.cmdstack:
            self.cmdstack[-1].eofReceived()
        else:
            self.end_process(0)


class HoneyPotExecProtocol(HoneyPotBaseProtocol):
    _log = Logger()

    # Longest accepted stdin line in line mode, bash's per-argument limit
    # (MAX_ARG_STRLEN). Bytes beyond it are dropped so an endless
    # unterminated stream cannot grow memory without bound.
    STDIN_LINE_MAX = 131072

    def __init__(self, avatar, execcmd):
        """
        IMPORTANT
        Before this, execcmd is 'bytes'. Here it converts to 'string' and
        commands work with string rather than bytes.
        """
        # The exec command is attacker input and need not be valid UTF-8.
        # Every caller reads execcmd right after construction, so it must
        # always be set.
        self.execcmd = execcmd.decode("utf8", errors="replace")

        # When the exec'd command is a shell reading commands from the channel
        # (`ssh host bash`), stdin is delivered to the cmdstack line by line
        # instead of being buffered raw in input_data.
        self.stdin_line_mode: bool = False
        self._stdin_line = bytearray()
        self._stdin_last_cr: bool = False

        HoneyPotBaseProtocol.__init__(self, avatar)

    def connectionMade(self) -> None:
        HoneyPotBaseProtocol.connectionMade(self)
        self.start_shell()

    def start_shell(self) -> None:
        """Run the exec command in a non-interactive shell, within the exec
        channel's fixed time limit."""
        self.setTimeout(60)
        self.cmdstack = [honeypot.HoneyPotShell(self, interactive=False)]
        # The parser treats newlines as statement separators, so a multi-line
        # exec payload (including loops/conditionals) is run as written.
        self.cmdstack[0].lineReceived(self.execcmd)

    def keystrokeReceived(self, keyID, modifier):
        if not self.stdin_line_mode:
            # Raw stdin of an exec command is already in the stdin log, where
            # the commands read it. Keeping a second copy here, grown by one
            # byte per keystroke, cost time quadratic in the size of an upload
            # and stalled the reactor for every other session.
            return
        if not isinstance(keyID, bytes):
            # A function key parsed from an escape sequence has no place in a
            # line-based stdin stream.
            return
        last_cr = self._stdin_last_cr
        self._stdin_last_cr = keyID == b"\r"
        if keyID == b"\n" and last_cr:
            # The \n of a \r\n pair; the \r already dispatched the line.
            return
        # Control bytes are handled as a tty's line discipline would, with or
        # without a pty. Without a pty this is lenient by choice: a real pipe
        # passes \r, ^C, ^H/DEL and ^D to bash as plain bytes, so a CRLF
        # script fails there (`$'\r': command not found`, arguments ending in
        # \r) and ^D mid-stream is just data. Here a lone \r ends the line, ^C
        # drops it, backspace edits it and ^D on an empty line is EOF. That
        # keeps scripts saved with Windows line endings running, so their
        # downloads and later stages are still captured. The cost is a tell
        # for a client that sends a CRLF script on purpose to compare.
        # With a pty the input is also echoed, as bash 5.3 shows it.
        pty = self.terminal.has_pty
        if keyID in (b"\r", b"\n"):
            if pty:
                self.terminal.write(b"\n")
            self._dispatch_stdin_line()
        elif keyID == b"\x04" and not self._stdin_line:
            # CTRL-D on an empty line is EOF for the shell reading stdin.
            HoneyPotBaseProtocol.eofReceived(self)
        elif keyID in (b"\x08", b"\x7f"):
            # Backspace / delete: drop the last byte of the pending line. On
            # a pty, step back and clear to the end of the line, or ring the
            # bell when there is nothing to delete.
            self._echo(b"\x08\x1b[K" if self._stdin_line else b"\x07")
            del self._stdin_line[-1:]
        elif keyID == b"\x03":
            # CTRL-C: discard the pending line. On a pty it is an interrupt:
            # the command reading stdin, or else the shell, handles it.
            self._stdin_line.clear()
            if pty and self.cmdstack:
                self.cmdstack[-1].handle_CTRL_C()
        elif len(self._stdin_line) < self.STDIN_LINE_MAX:
            self._echo(keyID)
            self._stdin_line += keyID

    def _echo(self, data: bytes) -> None:
        """Echo typed input on a pty, unless it is a password."""
        if self.terminal.has_pty and not self.password_input:
            self.terminal.write(data)

    def _dispatch_stdin_line(self) -> None:
        """Run the accumulated stdin line through the command stack."""
        line = bytes(self._stdin_line)
        self._stdin_line.clear()
        self.lineReceived(line)

    def setInsertMode(self) -> None:
        """Insert-mode toggle requested when an interactive shell resumes; an
        exec channel has no recvline editor, so there is no mode to switch."""

    def eofReceived(self) -> None:
        if self.stdin_line_mode:
            if self._stdin_line:
                # A final line without a terminator still runs, as bash does
                # when its stdin ends without a newline.
                self._dispatch_stdin_line()
            readers = [
                item for item in self.cmdstack if getattr(item, "reads_stdin", False)
            ]
            if not readers:
                # The stdin-reading shell already exited (e.g. `exit`) and
                # ended the process; nothing is left to deliver EOF to.
                return
            # The shell learns of the EOF now even when a running command
            # receives it: once that command exits, the shell has nothing
            # more to read and must finish its buffered lines, then end.
            for shell in readers:
                shell.stdin_eof = True
        HoneyPotBaseProtocol.eofReceived(self)


class HoneyPotStdinShellProtocol(HoneyPotExecProtocol):
    """A shell session without a pty (`ssh -T host`). Real sshd then runs the
    login shell with the channel as its stdin, so it is not interactive: it
    reads command lines until EOF and shows no motd, prompt, echo or line
    editing."""

    def __init__(self, avatar):
        # There is no exec command: the commands come from stdin.
        HoneyPotExecProtocol.__init__(self, avatar, b"")
        self.stdin_line_mode = True

    def start_shell(self) -> None:
        # The base protocol's idle timeout applies, reset by each input line,
        # rather than the exec channel's fixed limit.
        shell = honeypot.HoneyPotShell(self, interactive=False, reads_stdin=True)
        # A login shell reading stdin names itself "-bash" in its errors.
        shell.name = "-bash"
        shell.syntax_label = None
        self.cmdstack = [shell]

    def keystrokeReceived(self, keyID, modifier):
        self.resetTimeout()
        HoneyPotExecProtocol.keystrokeReceived(self, keyID, modifier)


class HoneyPotInteractiveProtocol(HoneyPotBaseProtocol, recvline.HistoricRecvLine):
    def __init__(self, avatar):
        recvline.HistoricRecvLine.__init__(self)
        HoneyPotBaseProtocol.__init__(self, avatar)

    def connectionMade(self) -> None:
        self.displayMOTD()

        HoneyPotBaseProtocol.connectionMade(self)
        recvline.HistoricRecvLine.connectionMade(self)

        self.cmdstack = [honeypot.HoneyPotShell(self)]
        # Show the first prompt now that the interactive shell is on the stack.
        self.cmdstack[0].showPrompt()

        self.keyHandlers.update(
            {
                b"\x00": self.handle_NUL,  # NUL (NVT line ending, keepalive padding)
                b"\x01": self.handle_HOME,  # CTRL-A
                b"\x02": self.handle_LEFT,  # CTRL-B
                b"\x03": self.handle_CTRL_C,  # CTRL-C
                b"\x04": self.handle_CTRL_D,  # CTRL-D
                b"\x05": self.handle_END,  # CTRL-E
                b"\x06": self.handle_RIGHT,  # CTRL-F
                b"\x08": self.handle_BACKSPACE,  # CTRL-H
                b"\x09": self.handle_TAB,
                b"\x0b": self.handle_CTRL_K,  # CTRL-K
                b"\x0c": self.handle_CTRL_L,  # CTRL-L
                b"\x0e": self.handle_DOWN,  # CTRL-N
                b"\x10": self.handle_UP,  # CTRL-P
                b"\x15": self.handle_CTRL_U,  # CTRL-U
                b"\x16": self.handle_CTRL_V,  # CTRL-V
                b"\x1b": self.handle_ESC,  # ESC
            }
        )

    def displayMOTD(self) -> None:
        try:
            self.terminal.write(self.fs.file_contents("/etc/motd"))
        except Exception:
            pass

    def timeoutConnection(self) -> None:
        """
        this logs out when connection times out
        """
        assert self.terminal is not None
        self.terminal.write(b"timed out waiting for input: auto-logout\n")
        HoneyPotBaseProtocol.timeoutConnection(self)

    def connectionLost(self, reason: failure.Failure = connectionDone) -> None:
        HoneyPotBaseProtocol.connectionLost(self, reason)
        recvline.HistoricRecvLine.connectionLost(self, reason)
        self.keyHandlers = {}

    def initializeScreen(self) -> None:
        """
        Overriding super to prevent terminal.reset()
        """
        self.setInsertMode()

    def call_command(self, pp, cmd, *args):
        self.pp = pp
        self.setTypeoverMode()
        HoneyPotBaseProtocol.call_command(self, pp, cmd, *args)

    def characterReceived(self, ch, moreCharactersComing):
        """
        Easier way to implement password input?
        """
        self.resetTimeout()  # Reset the idle timeout
        if self.mode == "insert":
            self.lineBuffer.insert(self.lineBufferIndex, ch)
        else:
            self.lineBuffer[self.lineBufferIndex : self.lineBufferIndex + 1] = [ch]
        self.lineBufferIndex += 1
        if not self.password_input:
            assert self.terminal is not None
            self.terminal.write(ch)

    def handle_RETURN(self) -> None:
        if len(self.cmdstack) == 1:
            if self.lineBuffer:
                self.historyLines.append(b"".join(self.lineBuffer))
            self.historyPosition = len(self.historyLines)
        recvline.RecvLine.handle_RETURN(self)

    def handle_NUL(self) -> None:
        """
        Ignore NUL bytes. They are routine NVT traffic: telnet clients send
        CR NUL as the line ending per RFC 854, and some clients send stray NUL
        bytes as keepalive padding.
        """

    def handle_CTRL_C(self) -> None:
        if self.cmdstack:
            self.cmdstack[-1].handle_CTRL_C()

    def handle_CTRL_D(self) -> None:
        # CTRL-D at the terminal signals end-of-file on stdin.
        self.eofReceived()

    def handle_TAB(self) -> None:
        if self.cmdstack:
            self.cmdstack[-1].handle_TAB()

    def handle_CTRL_K(self) -> None:
        assert self.terminal is not None
        self.terminal.eraseToLineEnd()
        self.lineBuffer = self.lineBuffer[0 : self.lineBufferIndex]

    def handle_CTRL_L(self) -> None:
        """
        Handle a 'form feed' byte - generally used to request a screen
        refresh/redraw.
        """
        assert self.terminal is not None
        self.terminal.eraseDisplay()
        self.terminal.cursorHome()
        self.drawInputLine()

    def handle_CTRL_U(self) -> None:
        assert self.terminal is not None
        for _ in range(self.lineBufferIndex):
            self.terminal.cursorBackward()
            self.terminal.deleteCharacter()
        self.lineBuffer = self.lineBuffer[self.lineBufferIndex :]
        self.lineBufferIndex = 0

    def handle_CTRL_V(self) -> None:
        pass

    def handle_ESC(self) -> None:
        pass


class HoneyPotInteractiveTelnetProtocol(HoneyPotInteractiveProtocol):
    """
    Specialized HoneyPotInteractiveProtocol that provides Telnet specific
    overrides.
    """

    def __init__(self, avatar):
        HoneyPotInteractiveProtocol.__init__(self, avatar)

    def getProtoTransport(self):
        """
        Due to protocol nesting differences, we need to override how we grab
        the proper transport to access underlying Telnet information.
        """
        return self.terminal.transport.session.transport
