"""Authenticated trust decisions for one local account, separate from private keys.

An attacker who restores a complete older valid file can roll decisions back.
Live invalidation is process-local. Other processes must refresh their leases.
"""

import asyncio
import os
from dataclasses import asdict
from threading import Lock
from weakref import WeakSet

from client.application.directory import DeviceAvailability, DeviceCandidate
from client.crypto.encryption import decrypt_message, encrypt_message
from client.device._container import _derive
from client.device._files import _directory, _read, _transaction, _write
from client.device._live import _generation
from client.device.identity import validate_scope
from client.device.trust import Fingerprints, PeerTrust, TrustError, TrustState, peer_id
from client.protocol.canonical import MAX_JSON_BYTES, canonical_json_bytes, strict_json_loads


_DOMAIN = b"InfoSec-ChatRoom/v1/device-trust\x00"
_LIMIT = MAX_JSON_BYTES + 16 + 12 + 16
_subscribers = WeakSet()
_subscriber_lock = Lock()


def _encode(records):
    rows = []
    for peer in sorted(records):
        record = records[peer]
        row = asdict(record)
        del row["scope"]
        if record.username is None:
            del row["username"]  # Preserve canonical bytes for legacy records until manual verification.
        row["state"] = record.state.value
        rows.append(row)
    return canonical_json_bytes({"version": 1, "peers": rows})


def _decode(scope, plaintext):
    records = {}
    for row in strict_json_loads(plaintext)["peers"]:
        state = TrustState(row.pop("state"))
        fingerprints = Fingerprints(**row.pop("fingerprints"))
        record = PeerTrust(scope=scope, state=state, fingerprints=fingerprints, **row)
        records[(record.user_id, record.device_id)] = record
    if _encode(records) != plaintext:
        raise TrustError("Noncanonical trust store")
    return records


def _shares_revoked_binding(record, revoked):
    return (record.device_id == revoked.device_id
            or record.ed25519_public_key == revoked.ed25519_public_key
            or record.x25519_public_key == revoked.x25519_public_key)


class TrustStore:
    """Create explicitly once. Reads and writes never recreate lost decisions."""

    def __init__(self, root, scope, unlock):
        validate_scope(scope)
        self._root = root
        self._scope = scope
        self._unlock = unlock
        self._path = _directory(root, scope, trust=True)
        self._aad = _DOMAIN + canonical_json_bytes(asdict(scope))

    @property
    def scope(self):
        return self._scope

    def _subscribe(self, listener):
        with _subscriber_lock:
            _subscribers.add(listener)

    def _invalidate(self, peer=None):
        with _subscriber_lock:
            listeners = [item for item in _subscribers if item.store._path == self._path]
        for listener in listeners:
            listener.invalidate(peer)

    def _key(self, salt):
        try:
            return _derive(self._unlock(self._scope), _DOMAIN + salt)
        except Exception:
            raise TrustError("Trust store locked") from None

    def _save(self, path, records, salt, key, *, create=False):
        nonce, ciphertext = encrypt_message(key, _encode(records), self._aad)
        previous = None if create else _generation(path)
        _write(path, salt + nonce + ciphertext, create=create, limit=_LIMIT)
        if not create:
            # Only this process has already retired the affected peers selectively.
            current = _generation(path)
            with _subscriber_lock:
                for listener in _subscribers:
                    if listener.store._path == self._path:
                        listener._advance(previous, current)

    def _initialize(self):
        salt = os.urandom(16)
        key = self._key(salt)
        with _transaction(self._root, self._scope, trust=True, create=True) as path:
            self._invalidate()
            self._save(path, {}, salt, key, create=True)

    async def initialize(self):
        await asyncio.to_thread(self._initialize)

    def _access(self, peer, change=None, publish=None):
        try:
            with _transaction(self._root, self._scope, trust=True) as path:
                if path is None:
                    raise TrustError("Trust store missing")
                blob = _read(path, limit=_LIMIT)
                if len(blob) < 44:
                    raise TrustError("Truncated trust store")
                salt = blob[:16]
                key = self._key(salt)
                plaintext = decrypt_message(key, blob[16:28], blob[28:], self._aad)
                records = _decode(self._scope, plaintext)
                old = records.get(peer)
                current = old if change is None else change(old)
                if current and current.state is TrustState.TRUSTED:
                    if current.username is not None:
                        for item in records.values():
                            if item.username is not None and (
                                (item.username == current.username) != (item.user_id == current.user_id)
                            ):
                                raise TrustError("Conflicting username or account binding")
                    if any(item.state is TrustState.REVOKED and _shares_revoked_binding(current, item)
                           for item in records.values()):
                        raise TrustError("Revoked device or key")
                if old != current:
                    self._invalidate(peer)
                    records[peer] = current
                    if current.state is TrustState.REVOKED:
                        # Retire previously approved aliases in the same encrypted write.
                        for other, item in records.items():
                            if item.state is TrustState.TRUSTED and _shares_revoked_binding(item, current):
                                self._invalidate(other)
                                records[other] = item.deny(TrustState.BLOCKED)
                    self._save(path, records, salt, key)
                if publish is not None:
                    publish(current)
                return current
        except Exception as error:
            self._invalidate()
            if isinstance(error, TrustError):
                raise
            raise TrustError("Trust store unavailable or corrupt") from None

    async def lookup(self, user_id, device_id):
        return await asyncio.to_thread(self._access, peer_id(user_id, device_id))

    async def approve(self, candidate: DeviceCandidate, expected: Fingerprints, *, revision=0):
        """Use independently confirmed fingerprints and the revision seen by the approver."""
        if type(candidate) is not DeviceCandidate:
            raise TrustError("Invalid device candidate")
        peer = peer_id(candidate.user_id, candidate.device_id)

        def approve_current(record):
            if type(revision) is not int or revision != (record.revision if record else 0):
                raise TrustError("Stale trust decision")
            initial = record or PeerTrust.unverified(self._scope, candidate)
            return initial.approve(candidate, expected)

        return await asyncio.to_thread(self._access, peer, approve_current)

    async def deny(self, user_id, device_id, state: TrustState):
        peer = peer_id(user_id, device_id)

        def deny_current(record):
            if record is None:
                raise TrustError("Unknown device")
            return record.deny(state)

        return await asyncio.to_thread(self._access, peer, deny_current)

    def _suspend(self, peer):
        # Serialize with an in-flight confirmation without unlocking or changing pins.
        try:
            with _transaction(self._root, self._scope, trust=True):
                self._invalidate(peer)
        except Exception:
            self._invalidate()
            raise TrustError("Trust suspension failed") from None

    async def suspend_peer(self, user_id, device_id):
        """Withdraw live access on an unsigned hint. Only deny() persists a decision."""
        await asyncio.to_thread(self._suspend, peer_id(user_id, device_id))

    def _confirm(self, candidate, publish):
        peer = peer_id(candidate.user_id, candidate.device_id)
        if candidate.availability is not DeviceAvailability.ACTIVE:
            self._suspend(peer)
            return None

        def observe(record):
            return record.observe(candidate) if record else None

        return self._access(peer, observe, publish)
