"""Lease only previously verified peer keys. Crypto callbacks never read storage."""

import asyncio
import math
from dataclasses import dataclass
from threading import Lock
from time import monotonic
from weakref import WeakSet

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from client.application.directory import DeviceCandidate
from client.crypto.key_manager import deserialize_ed25519_public_key
from client.crypto.serialization import decode_base64
from client.device._live import _generation
from client.device.trust import PeerTrust, TrustError, TrustState, peer_id
from client.device.trust_store import TrustStore


@dataclass(frozen=True, slots=True, repr=False)
class _Lease:
    record: PeerTrust
    key: Ed25519PublicKey
    deadline: float


class TrustResolver:
    def __init__(self, store: TrustStore, *, ttl=60, clock=monotonic):
        if type(ttl) not in (int, float) or not 0 < ttl <= 300 or not math.isfinite(ttl):
            raise TrustError("Invalid trust lifetime")
        self.store = store
        self._ttl = ttl
        self._clock = clock
        self._lock = Lock()
        self._leases = {}
        self._generation = None
        self._adapters = WeakSet()
        store._subscribe(self)

    def _attach(self, adapter):
        with self._lock:
            self._adapters.add(adapter)

    def _advance(self, previous, current):
        with self._lock:
            if self._generation == previous:
                self._generation = current

    def _storage_current(self):
        # Called at adapter boundaries, never from the memory-only key callback.
        with self._lock:
            expected = self._generation
        if expected is None:
            return True
        try:
            if _generation(self.store._path / "trust.v1") == expected:
                return True
        except OSError:
            pass
        return False

    def invalidate(self, peer=None):
        with self._lock:
            if peer is None:
                self._leases.clear()
                self._generation = None
            else:
                self._leases.pop(peer, None)
            adapters = list(self._adapters)
        # Never hold the lookup lock while waiting for a running crypto operation.
        for adapter in adapters:
            adapter.drop_trust(peer)

    def resolve_key(self, scope, peer_user_id, peer_device_id):
        if (scope != self.store.scope or type(peer_user_id) is not str or type(peer_device_id) is not str):
            return None
        with self._lock:
            lease = self._leases.get((peer_user_id, peer_device_id))
            if lease is not None and self._clock() < lease.deadline:
                return lease.key
        return None

    async def confirm_key(self, scope, candidate):
        if scope != self.store.scope or type(candidate) is not DeviceCandidate:
            return None
        peer = peer_id(candidate.user_id, candidate.device_id)

        def publish(record):
            if (record is None or record.scope != scope or record.state is not TrustState.TRUSTED
                    or not record.matches(candidate)):
                self.invalidate(peer)
                return
            key = deserialize_ed25519_public_key(decode_base64(record.ed25519_public_key))
            if not self._storage_current():
                self.invalidate()
            generation = _generation(self.store._path / "trust.v1")
            with self._lock:
                previous = self._leases.get(peer)
            if previous and (previous.record != record or not self._clock() < previous.deadline):
                self.invalidate(peer)
            with self._lock:
                self._generation = generation
                self._leases[peer] = _Lease(record, key, self._clock() + self._ttl)

        # Publish inside the store transaction so a concurrent denial cannot be undone.
        record = await asyncio.to_thread(self.store._confirm, candidate, publish)
        with self._lock:
            lease = self._leases.get(peer)
            if lease and lease.record == record and self._clock() < lease.deadline:
                return lease.key
        return None
