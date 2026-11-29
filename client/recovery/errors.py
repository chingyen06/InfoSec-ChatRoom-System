"""Exceptions for the P4 Secure Data Recovery module."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from client.recovery.models import MessageConflict


class RecoveryError(Exception):
    """Base exception for all P4 recovery, backup, and sync errors."""


class ValidationError(RecoveryError):
    """Raised when message, UUID, timestamp, or extension data is invalid."""


class AccountScopeError(ValidationError):
    """Raised when data belongs to a different account than the active context."""


class BackupFormatError(RecoveryError):
    """Raised when a backup envelope or payload has invalid structure or version."""


class BackupLimitError(RecoveryError):
    """Raised when a backup exceeds configured byte size or message count limits."""


class BackupKeyError(RecoveryError):
    """Raised when a required backup key is missing, unconfigured, or invalid."""


class BackupCryptoError(RecoveryError):
    """Raised when backup authenticated encryption or decryption/verification fails."""


class BackupStorageError(RecoveryError):
    """Raised when backup storage operations fail or a path escapes storage root."""


class MessageConflictError(RecoveryError):
    """Raised when messages share the same ID with differing normalized content."""

    def __init__(self, conflicts: tuple[MessageConflict, ...], message: str | None = None) -> None:
        self.conflicts = conflicts
        if message is None:
            ids = ", ".join(str(c.message_id) for c in conflicts[:5])
            suffix = "..." if len(conflicts) > 5 else ""
            message = f"Detected {len(conflicts)} message content conflict(s): {ids}{suffix}"
        super().__init__(message)


class RepositoryTransactionError(RecoveryError):
    """Raised when a repository read/write transaction fails unexpectedly."""


class AuthorizationRequiredError(RecoveryError):
    """Raised when cross-device recovery lacks formal P3 authorization."""


class InvalidStateTransitionError(RecoveryError):
    """Raised when a recovery request attempts an illegal state transition."""


class SyncError(RecoveryError):
    """Raised when remote message synchronization fails or violates protocol invariants."""
