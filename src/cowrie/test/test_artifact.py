# SPDX-FileCopyrightText: 2026 Michel Oosterhof <michel@oosterhof.net>
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests for cowrie/core/artifact.py content-addressed storage, the
# ABOUTME: duplicate flag, and how open artifacts are ended when idle or at shutdown.

from __future__ import annotations

import hashlib
import os
import tempfile
import unittest
from typing import Any
from unittest.mock import MagicMock, patch

from twisted.internet.task import Clock

from cowrie.core import artifact as artifact_module
from cowrie.core.artifact import (
    Artifact,
    QuotaExceededError,
    abort_open_artifacts,
    reserve_quota,
    store_by_hash,
    store_leftover_artifacts,
)
from cowrie.core.download import report_download

try:
    import tracemalloc

    _HAS_TRACEMALLOC = True
except ImportError:
    # PyPy has no tracemalloc.
    _HAS_TRACEMALLOC = False


class ArtifactDuplicateTests(unittest.TestCase):
    """close() must record whether the content already existed on disk."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()
        self._orig_artifact_dir = Artifact.artifactDir
        Artifact.artifactDir = self.tmpdir

    def tearDown(self) -> None:
        Artifact.artifactDir = self._orig_artifact_dir
        for name in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    def test_first_capture_is_not_duplicate(self) -> None:
        a = Artifact("first")
        a.write(b"unique-content-1")
        a.close()
        self.assertFalse(a.duplicate)

    def test_identical_content_is_duplicate(self) -> None:
        first = Artifact("first")
        first.write(b"same-bytes")
        first.close()

        second = Artifact("second")
        second.write(b"same-bytes")
        second.close()

        self.assertFalse(first.duplicate)
        self.assertTrue(second.duplicate)

    def test_empty_artifact_is_not_duplicate(self) -> None:
        a = Artifact("empty")
        a.close()
        self.assertFalse(a.duplicate)


class ArtifactLifetimeTests(unittest.TestCase):
    """An open artifact is ended when no data arrives for idle_timeout
    seconds, or when cowrie shuts down, so no temp file is left behind."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()
        self.clock = Clock()
        patches: tuple[Any, ...] = (
            patch.object(Artifact, "artifactDir", self.tmpdir),
            patch.object(Artifact, "idle_timeout", 60),
            patch.object(artifact_module, "reactor", self.clock),
            # Only this test's artifacts, not ones other tests left open.
            patch.object(Artifact, "open_artifacts", set()),
        )
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self._remove_tmpdir)

    def _remove_tmpdir(self) -> None:
        for name in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    def test_idle_artifact_is_aborted_and_stored(self) -> None:
        aborted: list[bool] = []
        a = Artifact("idle")
        a.on_abort = lambda: aborted.append(True)
        a.write(b"first")
        self.clock.advance(59)
        a.write(b"second")
        self.clock.advance(59)
        self.assertEqual(aborted, [])

        self.clock.advance(1)

        self.assertEqual(aborted, [True])
        self.assertTrue(a.closed)
        self.assertEqual(os.listdir(self.tmpdir), [a.shasum])

    def test_idle_artifact_without_owner_is_closed(self) -> None:
        a = Artifact("idle")

        self.clock.advance(60)

        self.assertTrue(a.closed)
        self.assertEqual(os.listdir(self.tmpdir), [])

    def test_failing_abort_still_closes(self) -> None:
        def broken() -> None:
            raise RuntimeError

        a = Artifact("idle")
        a.on_abort = broken

        with patch.object(artifact_module, "_log") as log:
            self.clock.advance(60)

        self.assertTrue(a.closed)
        log.failure.assert_called_once()
        self.assertIn("Stopping the transfer", log.failure.call_args.args[0])

    def test_close_stops_the_idle_deadline(self) -> None:
        aborted: list[bool] = []
        a = Artifact("done")
        a.on_abort = lambda: aborted.append(True)
        a.close()

        self.clock.advance(120)

        self.assertEqual(aborted, [])
        self.assertEqual(self.clock.getDelayedCalls(), [])

    def test_data_after_the_artifact_ended_is_dropped(self) -> None:
        # A transfer can still deliver a chunk after its artifact ended it;
        # that chunk must not fail on the closed file.
        a = Artifact("ended")
        a.write(b"kept")
        a.abort()

        a.write(b"late")

        with open(a.shasumFilename, "rb") as f:
            self.assertEqual(f.read(), b"kept")

    def test_zero_idle_timeout_never_aborts(self) -> None:
        with patch.object(Artifact, "idle_timeout", 0):
            a = Artifact("unbounded")

        self.clock.advance(3600)

        self.assertFalse(a.closed)
        a.close()

    def test_shutdown_aborts_every_open_artifact(self) -> None:
        aborted: list[str] = []
        done = Artifact("done")
        done.on_abort = lambda: aborted.append("done")
        done.close()
        running = []
        for label in ("one", "two"):
            a = Artifact(label)
            a.on_abort = lambda label=label: aborted.append(label)
            a.write(label.encode())
            running.append(a)

        abort_open_artifacts()

        self.assertEqual(sorted(aborted), ["one", "two"])
        self.assertTrue(all(a.closed for a in running))
        self.assertEqual(
            sorted(os.listdir(self.tmpdir)), sorted(a.shasum for a in running)
        )


class LeftoverArtifactTests(unittest.TestCase):
    """At startup, temp files a killed or crashed run left behind are stored
    under their SHA-256, or removed when empty. Other files are untouched."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()
        self.addCleanup(self._remove_tmpdir)

    def _remove_tmpdir(self) -> None:
        for name in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    def _file(self, name: str, data: bytes) -> None:
        with open(os.path.join(self.tmpdir, name), "wb") as f:
            f.write(data)

    def test_leftover_temp_files_are_stored_or_removed(self) -> None:
        self._file("tmpab_cd123", b"partial sample")
        self._file("tmp0000empt", b"")
        for other in ("notes.txt", "tmpshort", "wget-download_1234", "tmpABCDEFGH"):
            self._file(other, b"keep")

        store_leftover_artifacts(self.tmpdir)

        stored = hashlib.sha256(b"partial sample").hexdigest()
        self.assertEqual(
            sorted(os.listdir(self.tmpdir)),
            sorted(
                [stored, "notes.txt", "tmpshort", "wget-download_1234", "tmpABCDEFGH"]
            ),
        )
        with open(os.path.join(self.tmpdir, stored), "rb") as f:
            self.assertEqual(f.read(), b"partial sample")

    def test_leftover_already_captured_is_removed(self) -> None:
        stored = hashlib.sha256(b"sample").hexdigest()
        self._file(stored, b"sample")
        self._file("tmpzzzzzzzz", b"sample")

        store_leftover_artifacts(self.tmpdir)

        self.assertEqual(os.listdir(self.tmpdir), [stored])


class ArtifactQuotaTests(unittest.TestCase):
    """download_quota_size caps what the artifact store holds: a file that
    does not fit is discarded and what is stored stays."""

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()
        patches: tuple[Any, ...] = (
            patch.object(Artifact, "artifactDir", self.tmpdir),
            patch.object(Artifact, "idle_timeout", 0),
            patch.object(artifact_module, "_stored_bytes", {}),
            patch.dict(os.environ, {"COWRIE_HONEYPOT_DOWNLOAD_QUOTA_SIZE": "20"}),
        )
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.addCleanup(self._remove_tmpdir)

    def _remove_tmpdir(self) -> None:
        for name in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    def _store(self, data: bytes) -> Artifact:
        a = Artifact("quota")
        a.write(data)
        a.close()
        return a

    def test_file_within_the_quota_is_stored(self) -> None:
        a = self._store(b"x" * 20)

        self.assertFalse(a.discarded)
        self.assertEqual(os.listdir(self.tmpdir), [a.shasum])

    def test_file_past_the_quota_is_discarded(self) -> None:
        first = self._store(b"a" * 12)
        second = self._store(b"b" * 9)

        self.assertTrue(second.discarded)
        self.assertEqual(second.shasum, hashlib.sha256(b"b" * 9).hexdigest())
        self.assertEqual(second.size, 9)
        self.assertEqual(second.shasumFilename, "")
        self.assertEqual(os.listdir(self.tmpdir), [first.shasum])

    def test_smaller_file_still_fits_after_a_refusal(self) -> None:
        self._store(b"a" * 12)
        self._store(b"b" * 9)
        third = self._store(b"c" * 8)

        self.assertFalse(third.discarded)
        self.assertEqual(len(os.listdir(self.tmpdir)), 2)

    def test_duplicate_of_stored_content_is_not_refused(self) -> None:
        self._store(b"a" * 20)
        again = self._store(b"a" * 20)

        self.assertFalse(again.discarded)
        self.assertTrue(again.duplicate)

    def test_space_freed_by_the_operator_is_found(self) -> None:
        first = self._store(b"a" * 20)
        self.assertTrue(self._store(b"b" * 20).discarded)

        os.remove(first.shasumFilename)

        self.assertFalse(self._store(b"b" * 20).discarded)

    def test_artifacts_from_before_the_start_count(self) -> None:
        earlier = hashlib.sha256(b"e" * 15).hexdigest()
        with open(os.path.join(self.tmpdir, earlier), "wb") as f:
            f.write(b"e" * 15)

        self.assertTrue(self._store(b"a" * 6).discarded)
        self.assertFalse(self._store(b"a" * 5).discarded)

    def test_pending_temp_files_do_not_count(self) -> None:
        # Redirect captures of one session are all stored at logout: the
        # ones still waiting must not push the first one over the quota.
        paths = [os.path.join(self.tmpdir, f"redir_{n}") for n in range(3)]
        for n, path in enumerate(paths):
            with open(path, "wb") as f:
                f.write(bytes([n]) * 10)

        store_by_hash(paths[0], self.tmpdir)
        store_by_hash(paths[1], self.tmpdir)
        with self.assertRaises(QuotaExceededError):
            store_by_hash(paths[2], self.tmpdir)

    def test_zero_means_no_quota(self) -> None:
        with patch.dict(os.environ, {"COWRIE_HONEYPOT_DOWNLOAD_QUOTA_SIZE": "0"}):
            a = self._store(b"x" * 500)
            fits = reserve_quota(self.tmpdir, 10**12)

        self.assertFalse(a.discarded)
        self.assertTrue(fits)

    def test_store_by_hash_deletes_the_refused_file(self) -> None:
        path = os.path.join(self.tmpdir, "redir_0123")
        with open(path, "wb") as f:
            f.write(b"r" * 21)

        with self.assertRaises(QuotaExceededError) as raised:
            store_by_hash(path, self.tmpdir)

        self.assertEqual(raised.exception.size, 21)
        self.assertEqual(os.listdir(self.tmpdir), [])

    def test_leftover_past_the_quota_is_discarded(self) -> None:
        with open(os.path.join(self.tmpdir, "tmpab_cd123"), "wb") as f:
            f.write(b"p" * 21)

        store_leftover_artifacts(self.tmpdir)

        self.assertEqual(os.listdir(self.tmpdir), [])

    def test_discarded_download_is_reported(self) -> None:
        events = MagicMock()
        a = self._store(b"x" * 21)

        report_download(events, a, "http://192.0.2.1/x", destfile="x")

        eventid = events.dispatch.call_args.args[0]
        fields = events.dispatch.call_args.kwargs
        self.assertEqual(eventid, "cowrie.session.file_download.quota_exceeded")
        self.assertEqual(fields["shasum"], a.shasum)
        self.assertEqual(fields["size"], 21)
        self.assertEqual(fields["url"], "http://192.0.2.1/x")
        self.assertNotIn("outfile", fields)

    def test_stored_download_is_reported_as_before(self) -> None:
        events = MagicMock()
        a = self._store(b"x" * 20)

        report_download(events, a, "http://192.0.2.1/x")

        self.assertEqual(
            events.dispatch.call_args.args[0], "cowrie.session.file_download"
        )
        self.assertEqual(events.dispatch.call_args.kwargs["outfile"], a.shasumFilename)


class StoreByHashMemoryTests(unittest.TestCase):
    """Hashing a finished file must not hold the whole file in memory: its
    size is the sender's choice."""

    SIZE = 64 * 1024 * 1024

    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp()

    def tearDown(self) -> None:
        for name in os.listdir(self.tmpdir):
            os.remove(os.path.join(self.tmpdir, name))
        os.rmdir(self.tmpdir)

    @unittest.skipUnless(_HAS_TRACEMALLOC, "requires tracemalloc")
    def test_large_file_is_hashed_in_blocks(self) -> None:
        path = os.path.join(self.tmpdir, "large")
        with open(path, "wb") as f:
            # A hole: takes no space on disk, reads back as zeros.
            f.truncate(self.SIZE)
        expected = hashlib.sha256()
        for _ in range(self.SIZE // (1024 * 1024)):
            expected.update(bytes(1024 * 1024))

        tracemalloc.start()
        try:
            shasum, stored, duplicate = store_by_hash(path, self.tmpdir)
            _current, peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()

        self.assertEqual(shasum, expected.hexdigest())
        self.assertEqual(stored, os.path.join(self.tmpdir, shasum))
        self.assertFalse(duplicate)
        self.assertLess(peak, self.SIZE // 8)


if __name__ == "__main__":
    unittest.main()
