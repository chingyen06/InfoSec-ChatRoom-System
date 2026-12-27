"""Message persistence bound to a fixed local server/account scope."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterable, Mapping
from contextlib import closing
from dataclasses import dataclass
from typing import Any

from client.domain.context import AccountScope, AccountScopeError, normalize_uuid
from client.domain.messages import EnvelopeValidationError, MessageEnvelope, json_text
from client.storage.database import LocalDatabase
from client.storage.migrations import LocalDatabaseError


class MessageStorageError(LocalDatabaseError):
    """Message persistence failed; no SQL, paths or payload values included."""


def restore_message(scope: AccountScope, message_id: str, raw_json: str) -> MessageEnvelope:
    """Validate an archived envelope against its local key and owning account."""
    try:
        envelope = MessageEnvelope(raw_json)
        envelope.peer_for(scope.account_id)
        if envelope.id != message_id:
            raise EnvelopeValidationError("Stored message identifier does not match")
    except (EnvelopeValidationError, AccountScopeError):
        raise MessageStorageError("Stored message is invalid for the selected local account") from None
    return envelope


@dataclass(frozen=True)
class MessageConflict:
    message_id: str
    differing_fields: tuple[str, ...]


class MessageConflictError(MessageStorageError):
    """Conflicting IDs reject the entire batch; details contain no payload values."""

    def __init__(self, conflicts: Iterable[MessageConflict]):
        super().__init__("Message IDs have conflicting content; no messages were imported")
        self.conflicts = tuple(conflicts)


@dataclass(frozen=True)
class BatchImportResult:
    inserted: int
    skipped: int


@dataclass(frozen=True)
class MessageRepository:
    """Use a new instance when switching servers or accounts.

    Imports never replace an existing envelope or reset local message state.
    No method marks messages as trusted or decrypted. ID deduplication is separate
    from cryptographic replay protection; sequence is not a local message ID.
    """

    database: LocalDatabase
    scope: AccountScope

    def save_account(self, username: str) -> None:
        """Register local account metadata after the caller establishes identity."""
        if type(username) is not str or not 1 <= len(username) <= 64:
            raise AccountScopeError("Local username must contain between 1 and 64 characters")
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute(
                        """
                        INSERT INTO accounts (server_url, account_id, username) VALUES (?, ?, ?)
                        ON CONFLICT (server_url, account_id) DO UPDATE SET
                            username = excluded.username,
                            updated_at = strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                        """,
                        (self.scope.server_url, self.scope.account_id, username),
                    )
            except sqlite3.Error:
                raise MessageStorageError("Local account could not be saved") from None

    def save_message(self, message: MessageEnvelope | Mapping[str, Any]) -> MessageEnvelope:
        """Save one message idempotently and return its input snapshot."""
        envelope = message if isinstance(message, MessageEnvelope) else MessageEnvelope.from_message_out(message)
        self.import_messages_atomic((envelope,))
        return envelope

    def import_messages_atomic(
        self, messages: Iterable[MessageEnvelope | Mapping[str, Any]],
    ) -> BatchImportResult:
        """Insert unique messages or reject the whole batch on any failure.

        Validate and snapshot the iterable before writing. A write transaction
        covers the stored-ID checks and every insert, serializing concurrent
        importers. Skipped counts include duplicates in the batch and database.
        """
        unique: dict[str, MessageEnvelope] = {}
        batch_conflicts: dict[str, set[str]] = {}
        skipped = 0
        for message in messages:
            envelope = message if isinstance(message, MessageEnvelope) else MessageEnvelope.from_message_out(message)
            envelope.peer_for(self.scope.account_id)
            previous = unique.get(envelope.id)
            if previous is None:
                unique[envelope.id] = envelope
                continue
            differences = previous.differing_fields(envelope)
            if differences:
                batch_conflicts.setdefault(envelope.id, set()).update(differences)
            else:
                skipped += 1
        if batch_conflicts:
            raise MessageConflictError(
                MessageConflict(message_id, tuple(sorted(fields)))
                for message_id, fields in batch_conflicts.items()
            )
        if not unique:
            return BatchImportResult(inserted=0, skipped=0)

        scope = (self.scope.server_url, self.scope.account_id)
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    existing: dict[str, MessageEnvelope] = {}
                    ids = list(unique)
                    # Stay below SQLite's variable limit, including scope parameters.
                    for start in range(0, len(ids), 500):
                        chunk = ids[start:start + 500]
                        placeholders = ",".join("?" for _ in chunk)
                        rows = connection.execute(
                            "SELECT message_id, raw_json FROM envelopes "
                            "WHERE server_url = ? AND account_id = ? "
                            f"AND message_id IN ({placeholders})",
                            (*scope, *chunk),
                        )
                        for row in rows:
                            existing[row["message_id"]] = self._decode_stored(row["raw_json"], row["message_id"])
                    conflicts = []
                    for message_id, stored in existing.items():
                        differences = stored.differing_fields(unique[message_id])
                        if differences:
                            conflicts.append(MessageConflict(message_id, differences))
                    if conflicts:
                        raise MessageConflictError(sorted(conflicts, key=lambda item: item.message_id))
                    for message_id, envelope in unique.items():
                        if message_id not in existing:
                            self._insert_message(connection, envelope)
            except sqlite3.Error:
                raise MessageStorageError("Message batch could not be saved for the selected local account") from None
        return BatchImportResult(inserted=len(unique) - len(existing), skipped=skipped + len(existing))

    def _insert_message(self, connection: sqlite3.Connection, envelope: MessageEnvelope) -> None:
        peer_id = envelope.peer_for(self.scope.account_id)
        payload = envelope.to_message_out()
        scope = (self.scope.server_url, self.scope.account_id)
        connection.execute(
            """
            INSERT INTO conversations (server_url, account_id, peer_id) VALUES (?, ?, ?)
            ON CONFLICT (server_url, account_id, peer_id) DO NOTHING
            """,
            (*scope, peer_id),
        )
        connection.execute(
            """
            INSERT INTO envelopes (
                server_url, account_id, message_id, peer_id, type, version,
                sender_id, recipient_id, sender_device_id, recipient_device_id,
                ciphertext, nonce, sequence, signature, created_at, extensions_json, raw_json,
                session_id, created_at_us
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                *scope, envelope.id, peer_id, payload["type"], payload["version"],
                envelope.sender_id, envelope.recipient_id,
                normalize_uuid(payload["sender_device_id"]) if payload["sender_device_id"] is not None else None,
                normalize_uuid(payload["recipient_device_id"]) if payload["recipient_device_id"] is not None else None,
                payload["ciphertext"], payload["nonce"],
                str(payload["sequence"]) if payload["sequence"] is not None else None,
                payload["signature"], payload["created_at"], json_text(envelope.extensions()), envelope.raw_json,
                envelope.session_id, envelope.created_at_us,
            ),
        )
        connection.execute(
            "INSERT INTO message_states (server_url, account_id, message_id) VALUES (?, ?, ?)",
            (*scope, envelope.id),
        )

    def save_message_in_transaction(self, connection: sqlite3.Connection, message: MessageEnvelope) -> bool:
        """Join the caller's transaction for an atomic envelope + Outbox commit.

        Does not commit/rollback/close the connection. Preserve the same complete
        conflict checks and insertion behavior as batch import, including read
        and crypto state for an already archived envelope. True means inserted.
        """
        if not connection.in_transaction:
            raise MessageStorageError("An active local transaction is required")
        envelope = message if isinstance(message, MessageEnvelope) else MessageEnvelope.from_message_out(message)
        envelope.peer_for(self.scope.account_id)
        row = connection.execute("SELECT raw_json FROM envelopes WHERE server_url=? AND account_id=? AND message_id=?",
                                 (self.scope.server_url, self.scope.account_id, envelope.id)).fetchone()
        if row is not None:
            stored = self._decode_stored(row[0], envelope.id)
            differences = stored.differing_fields(envelope)
            if differences:
                raise MessageConflictError((MessageConflict(envelope.id, differences),))
            return False
        self._insert_message(connection, envelope)
        return True

    def get_message(self, message_id: str) -> MessageEnvelope | None:
        message_id = normalize_uuid(message_id)
        with closing(self.database.connect()) as connection:
            try:
                row = connection.execute(
                    "SELECT raw_json FROM envelopes WHERE server_url = ? AND account_id = ? AND message_id = ?",
                    (self.scope.server_url, self.scope.account_id, message_id),
                ).fetchone()
            except sqlite3.Error:
                raise MessageStorageError("Local message could not be read") from None
        if row is None:
            return None
        return self._decode_stored(row["raw_json"], message_id)

    def _decode_stored(self, raw_json: str, message_id: str) -> MessageEnvelope:
        return restore_message(self.scope, message_id, raw_json)
