# SPDX-FileCopyrightText: 2016-2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Stores honeypot artifacts (uploads, downloads, piped input) under their
# ABOUTME: SHA-256, and ends any left open: when no data arrives for a while, or at shutdown.

"""
This module contains code to handling saving of honeypot artifacts
These will typically be files uploaded to the honeypot and files
downloaded inside the honeypot, or input being piped in.

Code behaves like a normal Python file handle.

Example:

    with Artifact(name) as f:
        f.write("abc")

or:

    g = Artifact("testme2")
    g.write("def")
    g.close()

"""

from __future__ import annotations

import hashlib
import os
import re
import tempfile
import uuid
from typing import TYPE_CHECKING, Any, ClassVar

from twisted.internet import reactor
from twisted.logger import Logger

from cowrie.core.config import CowrieConfig

if TYPE_CHECKING:
    from collections.abc import Callable
    from types import TracebackType

    from twisted.internet.interfaces import IDelayedCall

_log = Logger()

# Bytes held by each artifact directory, kept while download_quota_size is set.
_stored_bytes: dict[str, int] = {}

# The name of a stored artifact: its SHA-256.
_STORED_NAME = re.compile(r"[0-9a-f]{64}")

# The names tempfile.NamedTemporaryFile gives an artifact's temp file.
_TEMP_NAME = re.compile(r"tmp[a-z0-9_]{8}")


def temp_download_path(prefix: str) -> str:
    """A unique download-dir path for a temp file that is renamed to its
    sha256 or serves as honeyfs realfile backing once written. The name
    carries no session or attacker-controlled text, only the prefix."""
    return os.path.join(
        CowrieConfig.get("honeypot", "download_path", fallback="."),
        f"{prefix}_{uuid.uuid4().hex}",
    )


def sha256_file(path: str) -> str:
    """The SHA-256 of a file, read in blocks: the file's size is the sender's
    choice, so it is never held in memory as a whole."""
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


class QuotaExceededError(Exception):
    """A file did not fit in download_quota_size and was discarded."""

    def __init__(self, shasum: str, size: int) -> None:
        super().__init__(f"{size} bytes do not fit in download_quota_size")
        self.shasum = shasum
        self.size = size


def _stored_size(directory: str) -> int:
    """Bytes the stored artifacts in a directory hold. Temp files of
    transfers still running, or of redirects stored at logout, do not count:
    each is checked when it is stored."""
    total = 0
    with os.scandir(directory) as entries:
        for entry in entries:
            try:
                if _STORED_NAME.fullmatch(entry.name):
                    total += entry.stat(follow_symlinks=False).st_size
            except FileNotFoundError:
                # Removed while the directory was being read.
                continue
    return total


def reserve_quota(directory: str, size: int) -> bool:
    """Whether size more bytes fit in the artifact store under
    download_quota_size. When they do, they count as stored from here on.

    The directory is read once and the total is kept in memory after that.
    It is read again before a file is refused, so space an operator or a
    cleanup job freed is found without a restart."""
    quota = CowrieConfig.getint("honeypot", "download_quota_size", fallback=0)
    if quota <= 0:
        return True
    used = _stored_bytes.get(directory)
    if used is None or used + size > quota:
        used = _stored_size(directory)
    fits = used + size <= quota
    _stored_bytes[directory] = used + size if fits else used
    return fits


_QUOTA_MESSAGE = (
    "Not storing file with SHA-256 %(shasum)s (%(size)s bytes): "
    "download_quota_size reached"
)


def report_download_discarded(
    events: Any, shasum: str, size: int, **fields: Any
) -> None:
    """Report a download that was discarded because the artifact store is
    full, in place of its file_download event."""
    events.dispatch(
        "cowrie.session.file_download.quota_exceeded",
        _QUOTA_MESSAGE,
        shasum=shasum,
        size=size,
        **fields,
    )


def report_upload_discarded(events: Any, shasum: str, size: int, **fields: Any) -> None:
    """Report an upload that was discarded because the artifact store is
    full, in place of its file_upload event."""
    events.dispatch(
        "cowrie.session.file_upload.quota_exceeded",
        _QUOTA_MESSAGE,
        shasum=shasum,
        size=size,
        **fields,
    )


def store_by_hash(path: str, artifact_dir: str) -> tuple[str, str, bool]:
    """Move a finished file into the artifact store, named by its SHA-256.

    Returns the hash, the stored path, and whether that content was already
    stored. A duplicate is deleted; the caller reports the outcome once, on
    its file_download event (duplicate=True).

    Raises QuotaExceededError when the file does not fit in
    download_quota_size. The file is deleted and what is stored stays."""
    shasum = sha256_file(path)
    stored = os.path.join(artifact_dir, shasum)
    if os.path.exists(stored):
        os.remove(path)
        return shasum, stored, True
    size = os.path.getsize(path)
    if not reserve_quota(artifact_dir, size):
        os.remove(path)
        raise QuotaExceededError(shasum, size)
    os.rename(path, stored)
    umask = os.umask(0)
    os.umask(umask)
    os.chmod(stored, 0o666 & ~umask)
    return shasum, stored, False


def store_leftover_artifacts(directory: str | None = None) -> None:
    """Deal with the temp files a previous run left in the download
    directory because it was killed or crashed before it could close them:
    store each under its SHA-256, or remove it when empty. Run at startup,
    before any artifact of this run exists."""
    directory = directory or Artifact.artifactDir
    try:
        names = os.listdir(directory)
    except FileNotFoundError:
        return
    for name in names:
        path = os.path.join(directory, name)
        if not _TEMP_NAME.fullmatch(name) or not os.path.isfile(path):
            continue
        if os.path.getsize(path) == 0:
            os.remove(path)
            continue
        try:
            shasum, _stored, _duplicate = store_by_hash(path, directory)
        except QuotaExceededError as e:
            _log.info(
                "Discarded partial download {name} left by an earlier run: {error}",
                name=name,
                error=str(e),
            )
            continue
        _log.info(
            "Stored partial download {name} left by an earlier run as {shasum}",
            name=name,
            shasum=shasum,
        )


def abort_open_artifacts() -> None:
    """End every artifact still open, as cowrie shuts down. Each owner stops
    its transfer and reports it while sessions still exist; whatever arrived
    is stored, so no temp file is left behind."""
    for artifact in list(Artifact.open_artifacts):
        artifact.abort()


class Artifact:
    artifactDir: str = CowrieConfig.get("honeypot", "download_path", fallback=".")
    # Seconds without new data after which an open artifact is ended; 0 means never.
    idle_timeout: int = CowrieConfig.getint(
        "honeypot", "download_idle_timeout", fallback=60
    )
    open_artifacts: ClassVar[set[Artifact]] = set()

    def __init__(self, label: str) -> None:
        self.label: str = label

        self.fp = tempfile.NamedTemporaryFile(  # pylint: disable=R1732
            dir=self.artifactDir, delete=False
        )
        self.tempFilename = self.fp.name
        self.closed: bool = False

        self.shasum: str = ""
        self.shasumFilename: str = ""
        self.duplicate: bool = False
        # Set by close(): the bytes received, and whether they were discarded
        # because they did not fit in download_quota_size.
        self.size: int = 0
        self.discarded: bool = False

        # Set by the owner of the transfer that fills this artifact: stops the
        # transfer and reports it as failed. Without one, ending only closes.
        self.on_abort: Callable[[], None] | None = None
        self._idle_call: IDelayedCall | None = None
        if self.idle_timeout > 0:
            self._idle_call = reactor.callLater(self.idle_timeout, self.abort)
        Artifact.open_artifacts.add(self)

    def __enter__(self) -> Any:
        return self.fp

    def __exit__(
        self,
        etype: type[BaseException] | None,
        einst: BaseException | None,
        etrace: TracebackType | None,
    ) -> bool:
        self.close()
        return True

    def write(self, data: bytes) -> None:
        if self.closed:
            # A transfer can still deliver data after its artifact was ended;
            # what was stored stays as it is.
            return
        self.fp.write(data)
        if self._idle_call is not None and self._idle_call.active():
            self._idle_call.reset(self.idle_timeout)

    def abort(self) -> None:
        """End this artifact before its transfer finished: let the owner stop
        the transfer, then store whatever arrived."""
        if self.closed:
            return
        _log.info(
            "Ending unfinished artifact {label} after {size} bytes",
            label=self.label,
            size=self.fp.tell(),
        )
        if self.on_abort is not None:
            try:
                self.on_abort()
            except Exception:
                _log.failure(
                    "Stopping the transfer for {label} failed", label=self.label
                )
        self.close()

    def fileno(self) -> Any:
        return self.fp.fileno()

    def close(self, keepEmpty: bool = False) -> tuple[str, str] | None:
        if self.closed:
            # Closing is idempotent: a command can close on its normal path and
            # again on exit() without the second call failing on the closed file.
            return None
        if self._idle_call is not None and self._idle_call.active():
            self._idle_call.cancel()
        Artifact.open_artifacts.discard(self)
        size: int = self.fp.tell()
        self.size = size
        if size == 0 and not keepEmpty:
            self.fp.close()
            self.closed = True
            try:
                os.remove(self.fp.name)
            except FileNotFoundError:
                pass
            return None

        self.fp.close()
        self.closed = True
        try:
            self.shasum, self.shasumFilename, self.duplicate = store_by_hash(
                self.fp.name, self.artifactDir
            )
        except QuotaExceededError as e:
            self.shasum = e.shasum
            self.discarded = True
            return None
        return self.shasum, self.shasumFilename
