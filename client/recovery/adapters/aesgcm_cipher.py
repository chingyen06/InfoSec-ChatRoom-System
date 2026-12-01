"""AES-256-GCM backup cipher and key provider adapters."""

from __future__ import annotations

import os
import uuid

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from client.recovery.errors import BackupCryptoError, BackupKeyError
from client.recovery.models import (
    BACKUP_ALGORITHM,
    KEY_LENGTH,
    NONCE_LENGTH,
    TAG_LENGTH,
    normalize_uuid,
)


def _validate_key_bytes(key: bytes) -> bytes:
    if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
        raise BackupKeyError(f"Backup key must be exactly {KEY_LENGTH} bytes")
    return key


class AesGcmBackupCipher:
    """BackupCipher implementation using cryptography's AESGCM (256-bit key, 12-byte nonce)."""

    algorithm: str = BACKUP_ALGORITHM

    def encrypt(self, key: bytes, plaintext: bytes, *, aad: bytes) -> tuple[bytes, bytes]:
        """Encrypt plaintext with a fresh 12-byte random nonce and AAD."""
        valid_key = _validate_key_bytes(key)
        if not isinstance(plaintext, bytes):
            raise BackupCryptoError("plaintext must be bytes")
        if not isinstance(aad, bytes) or len(aad) == 0:
            raise BackupCryptoError("aad must be non-empty bytes")

        nonce = os.urandom(NONCE_LENGTH)
        try:
            ciphertext = AESGCM(valid_key).encrypt(nonce, plaintext, aad)
        except Exception as exc:
            raise BackupCryptoError(f"Backup encryption failed: {exc}") from exc
        return nonce, ciphertext

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, *, aad: bytes) -> bytes:
        """Authenticate header AAD + tag and decrypt backup ciphertext."""
        valid_key = _validate_key_bytes(key)
        if not isinstance(nonce, bytes) or len(nonce) != NONCE_LENGTH:
            raise BackupCryptoError(f"nonce must be {NONCE_LENGTH} bytes")
        if not isinstance(ciphertext, bytes) or len(ciphertext) < TAG_LENGTH:
            raise BackupCryptoError("ciphertext is missing authentication tag")
        if not isinstance(aad, bytes) or len(aad) == 0:
            raise BackupCryptoError("aad must be non-empty bytes")

        try:
            return AESGCM(valid_key).decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            raise BackupCryptoError(
                "Backup integrity verification or decryption failed (wrong key or tampered data)"
            ) from exc
        except Exception as exc:
            raise BackupCryptoError(f"Backup decryption failed: {exc}") from exc


class UnconfiguredBackupKeyProvider:
    """Default BackupKeyProvider that refuses operations until P3 key storage is wired."""

    def get_backup_key(self, owner_id: uuid.UUID, key_id: str) -> bytes:
        raise BackupKeyError(
            "No BackupKeyProvider is configured (requires P3 secure key storage integration)"
        )

    def get_active_key_id(self, owner_id: uuid.UUID) -> str:
        raise BackupKeyError(
            "No BackupKeyProvider is configured (requires P3 secure key storage integration)"
        )


class InMemoryDemoKeyProvider:
    """Ephemeral in-memory BackupKeyProvider for tests and CLI demo ONLY.

    Keys live strictly in process memory and are lost when the process exits.
    This does NOT provide cross-process persistence or OS-backed secure key storage.
    """

    def __init__(self) -> None:
        self._keys: dict[tuple[uuid.UUID, str], bytes] = {}
        self._active_key_ids: dict[uuid.UUID, str] = {}

    def __repr__(self) -> str:
        return f"InMemoryDemoKeyProvider(accounts={len(self._active_key_ids)}, keys={len(self._keys)})"

    def register_key(
        self,
        owner_id: uuid.UUID,
        key_id: str,
        key: bytes,
        *,
        set_active: bool = True,
    ) -> None:
        """Register a dedicated 256-bit backup key in memory for owner_id."""
        owner_uuid = normalize_uuid(owner_id, "owner_id")
        if not isinstance(key_id, str) or not key_id.strip():
            raise BackupKeyError("key_id must be a non-empty string")
        normalized_key_id = key_id.strip()
        valid_key = _validate_key_bytes(key)
        self._keys[(owner_uuid, normalized_key_id)] = valid_key
        if set_active or owner_uuid not in self._active_key_ids:
            self._active_key_ids[owner_uuid] = normalized_key_id

    def create_ephemeral_key(self, owner_id: uuid.UUID, key_id: str | None = None) -> str:
        """Generate a new 256-bit random key in memory for demo or testing."""
        owner_uuid = normalize_uuid(owner_id, "owner_id")
        chosen_id = key_id.strip() if isinstance(key_id, str) and key_id.strip() else f"demo-{uuid.uuid4().hex[:12]}"
        self.register_key(owner_uuid, chosen_id, os.urandom(KEY_LENGTH), set_active=True)
        return chosen_id

    def get_backup_key(self, owner_id: uuid.UUID, key_id: str) -> bytes:
        owner_uuid = normalize_uuid(owner_id, "owner_id")
        if not isinstance(key_id, str) or not key_id.strip():
            raise BackupKeyError("key_id must be a non-empty string")
        key = self._keys.get((owner_uuid, key_id.strip()))
        if key is None:
            raise BackupKeyError(f"Backup key {key_id.strip()!r} not found for account {owner_uuid}")
        return key

    def get_active_key_id(self, owner_id: uuid.UUID) -> str:
        owner_uuid = normalize_uuid(owner_id, "owner_id")
        key_id = self._active_key_ids.get(owner_uuid)
        if key_id is None:
            raise BackupKeyError(f"No active backup key configured for account {owner_uuid}")
        return key_id
