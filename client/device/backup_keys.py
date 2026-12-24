"""Local backup key model for one authenticated vault transaction.

The caller must verify the current login, unlock grant and device status before
opening the transaction. This model provides neither persistence nor a provider.
"""

import re
import secrets
from dataclasses import dataclass, replace
from enum import Enum

from client.application.identity import DeviceIdentity
from client.device.identity import DeviceError, validate_scope


_VERSION = 1


class KeyPurpose(Enum):
    IDENTITY = "device-identity"
    SESSION = "session"
    TRUST = "trust-store"
    BACKUP = "backup-snapshot"
    ARCHIVE = "archive"
    TRANSFER = "transfer-wrapping"


class KeyState(Enum):
    ACTIVE = "active"
    DECRYPT_ONLY = "decrypt-only"
    REVOKED = "revoked"
    UNAVAILABLE = "unavailable"


class KeyUse(Enum):
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"


class KeyFailure(Enum):
    MISSING = "missing"
    LOCKED = "locked"
    UNAUTHORIZED = "unauthorized"
    CORRUPT = "corrupt"
    REVOKED = "revoked"
    EXPIRED = "expired"
    COLLISION = "collision"
    INVALID_STATE = "invalid-state"


class RecoveryKeyError(DeviceError):
    """Only a fixed failure category may leave the key boundary."""

    def __init__(self, reason: KeyFailure):
        self.reason = reason if type(reason) is KeyFailure else KeyFailure.CORRUPT
        super().__init__(self.reason.value)


def _check_identity(identity):
    if type(identity) is not DeviceIdentity:
        raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)
    try:
        validate_scope(identity.scope)
        if replace(identity) == identity and identity.x25519_key_ref != identity.ed25519_key_ref:
            return
    except (AttributeError, DeviceError, ValueError):
        pass
    raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)


def _valid_id(value):
    return type(value) is str and len(value) == 32 and re.fullmatch("[0-9a-f]{32}", value) is not None


@dataclass(frozen=True, slots=True, repr=False)
class _SnapshotKey:
    identity: DeviceIdentity
    key_id: str
    state: KeyState
    material: bytes | None
    purpose: KeyPurpose = KeyPurpose.BACKUP
    version: int = _VERSION

    def __post_init__(self):
        _check_identity(self.identity)
        if type(self.version) is not int or self.version != _VERSION or self.purpose is not KeyPurpose.BACKUP:
            raise RecoveryKeyError(KeyFailure.CORRUPT)
        if not _valid_id(self.key_id) or type(self.state) is not KeyState:
            raise RecoveryKeyError(KeyFailure.CORRUPT)
        if self.state in (KeyState.ACTIVE, KeyState.DECRYPT_ONLY):
            if type(self.material) is not bytes or len(self.material) != 32:
                raise RecoveryKeyError(KeyFailure.CORRUPT)
        elif self.material is not None:
            raise RecoveryKeyError(KeyFailure.CORRUPT)


class BackupKeySet:
    """One device's snapshot keys. Mutate only inside a single writer transaction."""

    DOMAIN = "InfoSec-ChatRoom/backup-keys"
    VERSION = _VERSION
    __slots__ = ("_identity", "_keys")

    def __init__(self, identity: DeviceIdentity):
        _check_identity(identity)
        self._identity = identity
        self._keys: dict[str, _SnapshotKey] = {}

    def _check(self, identity):
        _check_identity(identity)
        if identity != self._identity:
            raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)

    def _checked_entry(self, key_id):
        key = self._keys[key_id]
        if type(key) is not _SnapshotKey or key.identity != self._identity or key.key_id != key_id:
            raise RecoveryKeyError(KeyFailure.CORRUPT)
        return key

    def _lookup(self, identity, key_id):
        self._check(identity)
        if not _valid_id(key_id) or key_id not in self._keys:
            raise RecoveryKeyError(KeyFailure.MISSING)
        return self._checked_entry(key_id)

    def _active(self):
        active = [ref for ref in self._keys if self._checked_entry(ref).state is KeyState.ACTIVE]
        if len(active) > 1:
            raise RecoveryKeyError(KeyFailure.CORRUPT)
        return active[0] if active else None

    def active_id(self, identity: DeviceIdentity) -> str:
        self._check(identity)
        active = self._active()
        if active is None:
            raise RecoveryKeyError(KeyFailure.MISSING)
        return active

    def state(self, identity: DeviceIdentity, key_id: str) -> KeyState:
        return self._lookup(identity, key_id).state

    def _issue(self):
        try:
            key_id = secrets.token_hex(16)
            material = secrets.token_bytes(32)
        except Exception:
            raise RecoveryKeyError(KeyFailure.CORRUPT) from None
        key = _SnapshotKey(self._identity, key_id, KeyState.ACTIVE, material)
        if key_id in self._keys or any(old.material is not None and secrets.compare_digest(old.material, material)
                                       for old in self._keys.values()):
            raise RecoveryKeyError(KeyFailure.COLLISION)
        return key

    def create(self, identity: DeviceIdentity) -> str:
        self._check(identity)
        if self._active() is not None:
            raise RecoveryKeyError(KeyFailure.INVALID_STATE)
        key = self._issue()
        self._keys[key.key_id] = key
        return key.key_id

    def rotate(self, identity: DeviceIdentity, active_id: str) -> str:
        old = self._lookup(identity, active_id)
        if old.state is not KeyState.ACTIVE or self._active() != active_id:
            raise RecoveryKeyError(KeyFailure.INVALID_STATE)
        key = self._issue()
        self._keys.update({active_id: replace(old, state=KeyState.DECRYPT_ONLY), key.key_id: key})
        return key.key_id

    def retire(self, identity: DeviceIdentity, key_id: str, state: KeyState) -> None:
        old = self._lookup(identity, key_id)
        if (old.state not in (KeyState.ACTIVE, KeyState.DECRYPT_ONLY)
                or type(state) is not KeyState or state not in (KeyState.REVOKED, KeyState.UNAVAILABLE)):
            raise RecoveryKeyError(KeyFailure.INVALID_STATE)
        self._keys[key_id] = replace(old, state=state, material=None)

    def _key_for(self, identity: DeviceIdentity, key_id: str, *, purpose: KeyPurpose, use: KeyUse) -> bytes:
        """Internal cipher boundary. Never put the return value in a UI result."""
        if purpose is not KeyPurpose.BACKUP or type(use) is not KeyUse:
            raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)
        key = self._lookup(identity, key_id)
        if key.state is KeyState.REVOKED:
            raise RecoveryKeyError(KeyFailure.REVOKED)
        if key.state is KeyState.UNAVAILABLE:
            raise RecoveryKeyError(KeyFailure.MISSING)
        if key.state not in (KeyState.ACTIVE, KeyState.DECRYPT_ONLY) or key.material is None:
            raise RecoveryKeyError(KeyFailure.CORRUPT)
        if use is KeyUse.ENCRYPT and (key.state is not KeyState.ACTIVE or self._active() != key_id):
            raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)
        return key.material
