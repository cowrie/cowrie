# SPDX-FileCopyrightText: 2026 Sanchitha408
#
# SPDX-License-Identifier: BSD-3-Clause

# ABOUTME: Tests that the pool producer changes the guests list under guest_lock.
# ABOUTME: Regression tests for issue #40453 (unlocked append/remove vs consumers).

from __future__ import annotations

import unittest
from threading import Lock
from unittest.mock import MagicMock

from backend_pool.pool_service import (
    POOL_STATE_AVAILABLE,
    POOL_STATE_DESTROYED,
    Guest,
    PoolService,
)


class LockCheckedList(list[Guest]):
    """A list that records whether guest_lock was held for each change."""

    def __init__(self, lock: Lock) -> None:
        super().__init__()
        self._lock = lock
        self.changes: list[tuple[str, bool]] = []

    def append(self, item: Guest) -> None:
        self.changes.append(("append", self._lock.locked()))
        super().append(item)

    def remove(self, item: Guest) -> None:
        self.changes.append(("remove", self._lock.locked()))
        super().remove(item)


# The producer steps are name-mangled (double underscore), so name them here.
CREATE_GUESTS = "_PoolService__producer_create_guests"
REMOVE_DESTROYED = "_PoolService__producer_remove_destroyed"


def _guest(guest_id: int, state: str) -> Guest:
    return Guest(
        id=guest_id,
        client_ips=[],
        connected=0,
        state=state,
        prev_state=None,
        start_timestamp=0.0,
        freed_timestamp=-1,
        domain="dom",
        guest_ip=f"192.168.150.{guest_id}",
        name="",
        snapshot="snap",
    )


class ProducerGuestLockTests(unittest.TestCase):
    """The consumers iterate guests under guest_lock, so must the producer's edits."""

    def setUp(self) -> None:
        # Skip __init__: it builds a libvirt backend and reads the config.
        self.pool = PoolService.__new__(PoolService)
        self.pool.guest_lock = Lock()
        self.guests = LockCheckedList(self.pool.guest_lock)
        self.pool.guests = self.guests
        self.pool.guest_id = 0
        self.pool.max_vm = 2
        self.qemu = MagicMock()
        self.qemu.create_guest.return_value = ("dom", "snap", "192.168.150.10")
        self.pool.qemu = self.qemu

    def _create_guests(self) -> None:
        getattr(self.pool, CREATE_GUESTS)()

    def _remove_destroyed(self) -> None:
        getattr(self.pool, REMOVE_DESTROYED)()

    def test_creating_guests_appends_under_the_lock(self) -> None:
        self._create_guests()

        self.assertEqual(len(self.guests), 2)
        self.assertEqual(self.guests.changes, [("append", True)] * 2)

    def test_creating_a_guest_does_not_hold_the_lock_while_booting(self) -> None:
        # Booting a guest is slow; consumers must not wait for it.
        held_while_booting: list[bool] = []

        def create_guest(_is_ip_free: object) -> tuple[str, str, str]:
            held_while_booting.append(self.pool.guest_lock.locked())
            return "dom", "snap", "192.168.150.10"

        self.qemu.create_guest.side_effect = create_guest

        self._create_guests()

        self.assertEqual(held_while_booting, [False, False])

    def test_removing_destroyed_guests_happens_under_the_lock(self) -> None:
        self.guests.extend(
            [_guest(1, POOL_STATE_DESTROYED), _guest(2, POOL_STATE_AVAILABLE)]
        )

        self._remove_destroyed()

        self.assertEqual([g.id for g in self.guests], [2])
        self.assertEqual(self.guests.changes, [("remove", True)])


if __name__ == "__main__":
    unittest.main()
