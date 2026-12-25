"""Protocol interfaces defining P4 boundaries for P1, P2, and P3 integration."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from typing import Any, Protocol, runtime_checkable

from client.recovery.models import (
    AccountContext,
    AuthorizationDecision,
    BatchImportResult,
    MessageRecord,
    RecoveryRequest,
    RemoteMessagePage,
    SyncCheckpoint,
)


@runtime_checkable
class MessageRepository(Protocol):
    """P2 local message storage contract for snapshot, lookup, and atomic import."""

    def snapshot_messages(self, owner_id: uuid.UUID) -> list[MessageRecord]:
        """Return a transactionally consistent snapshot of messages for owner_id."""
        ...

    def get_messages_by_ids(
        self,
        owner_id: uuid.UUID,
        message_ids: Sequence[uuid.UUID],
    ) -> dict[uuid.UUID, MessageRecord]:
        """Look up existing messages for owner_id keyed by message ID."""
        ...

    def import_messages_atomic(
        self,
        owner_id: uuid.UUID,
        messages: Sequence[MessageRecord],
        *,
        dry_run: bool = False,
        checkpoint: SyncCheckpoint | None = None,
    ) -> BatchImportResult:
        """Validate, deduplicate, and atomically import messages (optionally with checkpoint)."""
        ...

    def get_sync_checkpoint(self, owner_id: uuid.UUID, source_name: str) -> SyncCheckpoint | None:
        """Retrieve the persisted sync checkpoint for owner_id and source_name."""
        ...


@runtime_checkable
class BackupStorage(Protocol):
    """Storage backend contract for reading and atomically writing encrypted backups."""

    def write_atomic(self, backup_ref: str, data: bytes) -> str:
        """Atomically persist encrypted backup bytes without corrupting existing data."""
        ...

    def read_bytes(self, backup_ref: str, *, max_bytes: int | None = None) -> bytes:
        """Read encrypted backup bytes, enforcing max_bytes if provided."""
        ...

    def exists(self, backup_ref: str) -> bool:
        """Return True if a backup exists at backup_ref."""
        ...


@runtime_checkable
class BackupCipher(Protocol):
    """Authenticated encryption contract for backup payloads."""

    algorithm: str

    def encrypt(self, key: bytes, plaintext: bytes, *, aad: bytes) -> tuple[bytes, bytes]:
        """Encrypt plaintext with key and AAD, returning (nonce, ciphertext_with_tag)."""
        ...

    def decrypt(self, key: bytes, nonce: bytes, ciphertext: bytes, *, aad: bytes) -> bytes:
        """Verify tag and decrypt ciphertext with key, nonce, and AAD."""
        ...


@runtime_checkable
class BackupKeyProvider(Protocol):
    """P3 key-management contract supplying dedicated 256-bit backup keys."""

    def get_backup_key(self, owner_id: uuid.UUID, key_id: str) -> bytes:
        """Return the 32-byte backup key for owner_id and key_id."""
        ...

    def get_active_key_id(self, owner_id: uuid.UUID) -> str:
        """Return the active backup key identifier for owner_id."""
        ...


class ScopedBackupKeyProvider(BackupKeyProvider, Protocol):
    """Formal v2 keys bind the local context and the operation before any key lookup."""

    def backup_scope(self, account: AccountContext, *, restore: bool) -> str: ...

    def check_current(self) -> None: ...


def backup_scope(provider: BackupKeyProvider, account: AccountContext, *, restore: bool) -> str | None:
    method = getattr(provider, "backup_scope", None)
    return None if method is None else method(account, restore=restore)


@runtime_checkable
class RemoteMessageSource(Protocol):
    """P1 remote history source contract for incremental synchronization."""

    source_name: str
    is_complete_history: bool

    def fetch_page(
        self,
        owner_id: uuid.UUID,
        cursor: str | None = None,
        *,
        limit: int = 100,
    ) -> RemoteMessagePage:
        """Fetch one page of remote messages starting from cursor."""
        ...


@runtime_checkable
class RecoveryAuthorizer(Protocol):
    """P3 cross-device recovery authorization contract."""

    def authorize_cross_device_recovery(
        self,
        request: RecoveryRequest,
        *,
        proof: Mapping[str, Any] | None = None,
    ) -> AuthorizationDecision:
        """Verify cross-device recovery authorization and return an AuthorizationDecision."""
        ...

    def restore_authorized(self, request: RecoveryRequest, account: AccountContext,
                           recovery_manager, *, dry_run: bool): ...

    def invalidate_request(self, request: RecoveryRequest) -> None: ...
