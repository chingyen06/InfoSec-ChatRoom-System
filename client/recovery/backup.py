"""Encrypted snapshot backup manager for P4 Secure Data Recovery."""

from __future__ import annotations

import uuid

from client.recovery.adapters.aesgcm_cipher import (
    AesGcmBackupCipher,
    UnconfiguredBackupKeyProvider,
)
from client.recovery.errors import (
    AccountScopeError,
    BackupKeyError,
    BackupLimitError,
    MessageConflictError,
)
from client.recovery.interfaces import (
    BackupCipher,
    BackupKeyProvider,
    BackupStorage,
    MessageRepository,
    backup_scope,
)
from client.recovery.models import (
    BACKUP_FORMAT_VERSION,
    SCOPED_BACKUP_VERSION,
    KEY_LENGTH,
    AccountContext,
    BackupConfig,
    BackupEnvelope,
    BackupHeader,
    BackupResult,
    MessageConflict,
    MessageRecord,
    canonical_json_bytes,
    format_timestamp_utc,
    utcnow,
)


class BackupManager:
    """Coordinates consistent snapshots, authenticated encryption, and atomic backup writes."""

    def __init__(
        self,
        repository: MessageRepository,
        storage: BackupStorage,
        cipher: BackupCipher | None = None,
        key_provider: BackupKeyProvider | None = None,
        config: BackupConfig | None = None,
    ) -> None:
        self._repository = repository
        self._storage = storage
        self._cipher: BackupCipher = cipher if cipher is not None else AesGcmBackupCipher()
        self._key_provider: BackupKeyProvider = (
            key_provider if key_provider is not None else UnconfiguredBackupKeyProvider()
        )
        self._config = config if config is not None else BackupConfig()

    def create_backup(
        self,
        account: AccountContext,
        backup_ref: str,
        *,
        key_id: str | None = None,
    ) -> BackupResult:
        """Export an encrypted, integrity-protected backup of account's local messages."""
        if getattr(self._key_provider, "transfer_only", False) is not False:
            raise BackupKeyError("Transfer keys cannot create backups")
        scope_id = backup_scope(self._key_provider, account, restore=False)
        version = SCOPED_BACKUP_VERSION if scope_id is not None else BACKUP_FORMAT_VERSION
        chosen_key_id = (
            key_id.strip()
            if isinstance(key_id, str) and key_id.strip()
            else self._key_provider.get_active_key_id(account.account_id)
        )
        key = self._key_provider.get_backup_key(account.account_id, chosen_key_id)
        if not isinstance(key, bytes) or len(key) != KEY_LENGTH:
            raise BackupKeyError(f"Backup key must be exactly {KEY_LENGTH} bytes")

        messages = self._repository.snapshot_messages(account.account_id)
        if len(messages) > self._config.max_messages:
            raise BackupLimitError(
                f"Snapshot contains {len(messages)} messages, exceeding max_messages ({self._config.max_messages})"
            )

        seen: dict[uuid.UUID, MessageRecord] = {}
        conflicts: list[MessageConflict] = []
        for msg in messages:
            if not msg.belongs_to(account.account_id):
                raise AccountScopeError(
                    f"Message {msg.id} does not belong to account {account.account_id}"
                )
            prev = seen.get(msg.id)
            if prev is not None and not prev.content_equals(msg):
                conflicts.append(
                    MessageConflict(
                        message_id=msg.id,
                        source="snapshot",
                        differing_fields=prev.differing_fields(msg),
                    )
                )
            seen[msg.id] = msg
        if conflicts:
            raise MessageConflictError(tuple(conflicts))

        created_at = utcnow()
        backup_id = uuid.uuid4()
        header = BackupHeader(
            format_version=version,
            scope_id=scope_id,
            algorithm=self._cipher.algorithm,
            backup_id=backup_id,
            owner_id=account.account_id,
            created_at=created_at,
            key_id=chosen_key_id,
        )

        # Keep decrypted snapshot strictly in memory; only ciphertext reaches storage.
        payload_obj = {
            "format_version": version,
            **({"scope_id": scope_id} if scope_id is not None else {}),
            "backup_id": str(backup_id),
            "owner_id": str(account.account_id),
            "created_at": format_timestamp_utc(created_at),
            "message_count": len(messages),
            "messages": [msg.to_dict() for msg in messages],
        }
        plaintext_bytes = canonical_json_bytes(payload_obj)
        nonce, ciphertext = self._cipher.encrypt(
            key,
            plaintext_bytes,
            aad=header.canonical_aad_bytes(),
        )

        envelope = BackupEnvelope.from_raw_crypto(header, nonce, ciphertext)
        envelope_bytes = envelope.to_bytes()
        if len(envelope_bytes) > self._config.max_backup_bytes:
            raise BackupLimitError(
                f"Encrypted backup size {len(envelope_bytes)} bytes exceeds max_backup_bytes ({self._config.max_backup_bytes})"
            )

        if scope_id is not None:
            self._key_provider.check_current()
        stored_ref = self._storage.write_atomic(backup_ref, envelope_bytes)
        return BackupResult(
            backup_id=backup_id,
            owner_id=account.account_id,
            key_id=chosen_key_id,
            created_at=created_at,
            message_count=len(messages),
            bytes_written=len(envelope_bytes),
            storage_ref=stored_ref,
        )
