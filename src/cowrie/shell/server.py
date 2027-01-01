# SPDX-FileCopyrightText: 2015-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause


from __future__ import annotations

import configparser
import json
import os
import random
import shutil
import time
from contextlib import contextmanager
from typing import TYPE_CHECKING

from twisted.internet import reactor
from twisted.logger import Logger

from cowrie.core.artifact import store_by_hash, temp_download_path
from cowrie.core.config import CowrieConfig
from cowrie.core.resources import open_data_binary
from cowrie.shell import fs

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from twisted.cred.portal import IRealm
    from twisted.internet.interfaces import IDelayedCall

    from cowrie.core.events import EventLog
    from cowrie.shell.honeypot import JobProtocol


class CpuAllowance:
    """
    The CPU time one connection may spend running shell commands.

    Commands run in the reactor thread, so the CPU time one connection uses
    is time no other session is served. The allowance starts full at
    ``limit`` seconds, drains by the CPU time used inside ``charged()``
    blocks, and refills at ``refill_rate`` seconds per second that passes, up
    to ``limit``. Waiting costs nothing: a command that sleeps or reads its
    input uses no CPU time.
    """

    limit: float = CowrieConfig.getfloat("honeypot", "session_cpu_limit", fallback=30.0)
    refill_rate: float = 0.1

    def __init__(
        self,
        cpu_clock: Callable[[], float] = time.thread_time,
        wall_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.cpu_clock = cpu_clock
        self.wall_clock = wall_clock
        self.available = self.limit
        # All the CPU time charged so far, for the report when the connection ends.
        self.used = 0.0
        # How many charged() blocks are open; only the outermost one counts.
        self.depth = 0
        self.cpu_mark = 0.0
        self.wall_mark = wall_clock()

    def _settle(self) -> None:
        """Bring ``available`` up to date with both clocks."""
        cpu = self.cpu_clock()
        wall = self.wall_clock()
        if self.depth:
            self.available -= cpu - self.cpu_mark
            self.used += cpu - self.cpu_mark
        self.available = min(
            self.limit, self.available + (wall - self.wall_mark) * self.refill_rate
        )
        self.cpu_mark = cpu
        self.wall_mark = wall

    @contextmanager
    def charged(self) -> Iterator[None]:
        """Charge the CPU time used inside the block to the allowance."""
        self._settle()
        self.depth += 1
        try:
            yield
        finally:
            self._settle()
            self.depth -= 1

    def spent(self) -> bool:
        """Whether the allowance is used up. A limit of 0 means no limit."""
        if not self.limit:
            return False
        self._settle()
        return self.available <= 0


class ExpansionAllowance:
    """
    The text one connection may produce by shell expansion, in characters.

    Expansions are not input, so the input limits do not bound them: a
    variable assigned from itself (``x=$x$x``) doubles with every statement,
    and a short line can fill many variables from one large one. Every
    variable, arithmetic and command-substitution result of the connection
    is charged here, in whichever shell or subshell it happens. The
    allowance never refills, so the expanded text a connection holds in
    memory cannot pass ``limit``.
    """

    limit: int = CowrieConfig.getint(
        "honeypot", "session_expansion_limit", fallback=1048576
    )

    def __init__(self) -> None:
        # All the characters charged so far.
        self.used = 0

    def charge(self, size: int) -> None:
        """Charge ``size`` characters to the allowance."""
        self.used += size

    def spent(self) -> bool:
        """Whether the allowance is used up. A limit of 0 means no limit."""
        return bool(self.limit) and self.used > self.limit


class BackgroundJobs:
    """
    The background jobs ("a &") of one connection that are still running.

    A job outlives the client, so that what it downloads is still captured,
    but a job that waits (``sleep 100000 &``) would keep the connection's
    filesystem for as long as it likes. A job therefore runs for at most
    ``linger`` seconds after the connection has closed, and a connection has
    at most ``limit`` jobs at a time.
    """

    limit: int = 20
    linger: float = 120.0

    def __init__(self) -> None:
        self.running: set[JobProtocol] = set()
        # Set while the connection is closed and jobs are still running: what
        # to do once the last one has ended, and the call that ends them all.
        self._when_done: Callable[[], None] | None = None
        self._deadline: IDelayedCall | None = None

    def add(self, job: JobProtocol) -> bool:
        """Count a new job. False when the connection has as many as it may."""
        if len(self.running) >= self.limit:
            return False
        self.running.add(job)
        return True

    def discard(self, job: JobProtocol) -> None:
        """The job has ended."""
        self.running.discard(job)
        if not self.running and self._when_done is not None:
            when_done, self._when_done = self._when_done, None
            if self._deadline is not None and self._deadline.active():
                self._deadline.cancel()
            self._deadline = None
            when_done()

    def connection_closed(self, when_done: Callable[[], None]) -> None:
        """Call ``when_done`` once no job is running: now, when the last one
        ends, or after ``linger`` seconds, when those left are ended."""
        if not self.running:
            when_done()
            return
        self._when_done = when_done
        self._deadline = reactor.callLater(self.linger, self.stop)

    def stop(self) -> None:
        """End every job that is still running."""
        for job in list(self.running):
            job.stop()


class CowrieServer:
    """
    The emulated machine of one connection. Every channel and SFTP
    subsystem of the connection shares its filesystem.
    """

    _log = Logger()

    def __init__(self, realm: IRealm) -> None:
        self.fs: fs.HoneyPotFilesystem | None = None
        self.cpu = CpuAllowance()
        self.expansion = ExpansionAllowance()
        self.jobs = BackgroundJobs()
        # The hash each backing file was last reported with.
        self._reported: dict[str, str] = {}
        self.process = None
        # The connection's sshd process and the last process ID one of its
        # channels handed out; the first channel chooses them.
        self.login_pid: int | None = None
        self.last_pid: int = 0
        self.hostname: str = CowrieConfig.get("honeypot", "hostname", fallback="svr04")
        try:
            arches = [
                arch.strip()
                for arch in CowrieConfig.get(
                    "shell", "arch", fallback="linux-x64-lsb"
                ).split(",")
            ]
            self.arch = random.choice(arches)
        except configparser.Error:
            self.arch = "linux-x64-lsb"

        self._log.info(
            "Initialized emulated server as architecture: {arch}", arch=self.arch
        )

    def logout(self, events: EventLog | None) -> None:
        """The connection has closed: store what it wrote. Its background
        jobs go on with the same files, so as long as one is running this
        stores copies, and what the jobs changed is stored when they end."""
        if self.jobs.running:
            self._store_files(events, keep=True)
        self.jobs.connection_closed(lambda: self._store_files(events))

    def _store_files(self, events: EventLog | None, keep: bool = False) -> None:
        """Store what the connection wrote, each file once with its final
        content, and report it on ``events``. Empty files are deleted. With
        ``keep`` the files stay in use and copies of them are stored; a file
        that is the same the next time is not reported again."""
        if self.fs is None:
            return
        for realfile, destfile in self.fs.backing_file_paths().items():
            try:
                result = self._store_file(realfile, keep)
            except FileNotFoundError:
                continue
            except OSError as e:
                self._log.error(
                    "Failed to store backing file {path}: {error!r}",
                    path=realfile,
                    error=e,
                )
                continue
            if result is None or self._reported.get(realfile) == result[0]:
                continue
            shasum, stored, duplicate = result
            self._reported[realfile] = shasum
            if events is not None:
                events.dispatch(
                    "cowrie.session.file_download",
                    "Saved redir contents with SHA-256 %(shasum)s to %(outfile)s",
                    duplicate=duplicate,
                    outfile=stored,
                    shasum=shasum,
                    destfile=destfile,
                )
        if not keep:
            self.fs.backing_files.clear()

    @staticmethod
    def _store_file(realfile: str, keep: bool) -> tuple[str, str, bool] | None:
        """Store one backing file, or with ``keep`` a copy of it, and return
        what store_by_hash does, or None for an empty file."""
        if os.path.getsize(realfile) == 0:
            if not keep:
                os.remove(realfile)
            return None
        source = realfile
        if keep:
            source = temp_download_path("redir")
            shutil.copyfile(realfile, source)
        download_path = CowrieConfig.get("honeypot", "download_path", fallback=".")
        return store_by_hash(source, download_path)

    def initFileSystem(self, home: str) -> None:
        """
        Create the emulated filesystem on first use. Not all connections need
        one. Every later channel and SFTP subsystem of the connection shares
        it, so a file written in one channel is there in the next.

        Channels of a connection are assumed to run one after another, as
        every multi-channel session seen in the wild does: each channel
        finds the files the previous one left. What the connection wrote is
        stored at logout.
        """
        if self.fs is not None:
            return
        self.fs = fs.HoneyPotFilesystem(self.arch, home)

        processes = CowrieConfig.get("shell", "processes", fallback=None)
        try:
            if processes:
                with open(processes, encoding="utf-8") as f:
                    cmdoutput = json.load(f)
            else:
                with open_data_binary("cmdoutput.json") as f:
                    cmdoutput = json.load(f)
            self.process = cmdoutput["command"]["ps"]
        except (FileNotFoundError, KeyError, json.JSONDecodeError) as e:
            self._log.info("Could not load process list {error!r}", error=e)
            self.process = None
