"""P4 repository contract over the P2 database, fixed to one server/account.

The codec preserves the entire MessageOut under a versioned namespace rather
than flattening its fields into P4 extensions. Untagged P4/demo records cannot
establish their source server and are rejected. The caller must authenticate
the backup/source; the embedded server label is a consistency check, not proof.

Use synchronously off the UI thread. Accounts must already be initialized by
P2. Imports include original envelopes and optional authenticated archive copies.
A copy that is expired, lost its key or belongs to a revoked peer is left out and
listed in omitted; its envelope is always kept. Any other archive error fails the batch.
No keys, replay state, read receipts, Outbox or network work. Existing local verification/decryption state is retained.

Do not wire the current P4 SyncManager yet (C04): its extension reconciliation
can replace a security-field difference before this repository sees the input.
"""

from collections.abc import Mapping
from contextlib import closing, contextmanager
from dataclasses import dataclass, field
from typing import Callable
import sqlite3
import uuid

from client.domain.context import AccountScope, AccountScopeError as P2ScopeError
from client.domain.messages import EnvelopeValidationError, MessageEnvelope
from client.recovery.errors import AccountScopeError, RepositoryTransactionError, ValidationError
from client.recovery.archive import attach_archive, split_archive
from client.recovery.errors import BackupCryptoError, BackupKeyError, MessageConflictError
from client.device.archive_keys import ArchiveError, ArchiveOmitted
from client.storage.archives import ArchiveRepository
from client.recovery.models import BatchImportResult, MessageConflict, MessageRecord, SyncCheckpoint
from client.recovery.models import format_timestamp_utc, normalize_uuid
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository, restore_message
from client.storage.messages import MessageConflictError as P2ConflictError
from client.storage.migrations import LocalDatabaseError


P2_ENVELOPE_EXTENSION = "infosec-chatroom/p2-envelope"
_CODEC_VERSION = 1
_CHUNK_SIZE = 500


def _identifier(value):
    try:
        return normalize_uuid(value)
    except ValidationError:
        raise ValidationError("Recovery identifiers must be UUIDs") from None


def _text(value, *, allow_empty=False):
    try:
        if type(value) is not str or (not allow_empty and not value.strip()):
            raise ValueError
        value.encode("utf-8")
        return value if allow_empty else value.strip()
    except (ValueError, UnicodeError):
        raise ValidationError("Recovery source and cursor must be valid UTF-8 text") from None


@dataclass(frozen=True, repr=False)
class RecoveryRepositoryAdapter:
    database: LocalDatabase
    scope: AccountScope
    transaction_guard: Callable[[], None] | None = None
    archive: ArchiveRepository | None = None
    recovery_grant: object | None = None
    selection: str = "all"
    omitted: set[str] = field(default_factory=set, compare=False)

    def __post_init__(self):
        if not isinstance(self.database, LocalDatabase) or type(self.scope) is not AccountScope:
            raise ValidationError("Recovery repository requires a P2 database and fixed account scope")
        if self.archive is not None and (self.archive.scope != self.scope or self.archive.database is not self.database):
            raise AccountScopeError("Archive scope mismatch")
        if self.transaction_guard is not None and not callable(self.transaction_guard):
            raise ValidationError("Recovery transaction guard must be callable")
        if self.selection not in ("all", "restored", "verified"):
            raise ValidationError("Unknown snapshot selection")

    def _owner(self, owner_id):
        owner = _identifier(owner_id)
        if str(owner) != self.scope.account_id:
            raise AccountScopeError("Recovery account does not match the bound P2 account")
        return owner

    def encode_message(self, message):
        """Encode an envelope from this already selected source scope losslessly."""
        try:
            envelope = message if type(message) is MessageEnvelope else MessageEnvelope.from_message_out(message)
            envelope.peer_for(self.scope.account_id)
            payload = envelope.to_message_out()
            return MessageRecord(
                id=envelope.id, sender_id=envelope.sender_id, recipient_id=envelope.recipient_id,
                ciphertext=payload["ciphertext"], nonce=payload["nonce"], created_at=payload["created_at"],
                extensions={P2_ENVELOPE_EXTENSION: {"format_version": _CODEC_VERSION,
                            "server_url": self.scope.server_url, "account_id": self.scope.account_id,
                            "message_out": payload}},
            )
        except P2ScopeError:
            raise AccountScopeError("Recovery message does not belong to the bound account") from None
        except (EnvelopeValidationError, ValidationError, ValueError, TypeError, RecursionError):
            raise ValidationError("Recovery message cannot be encoded as a scoped P2 envelope") from None

    def decode_message(self, record):
        """Snapshot mutable P4 extensions, then cross-check every projected field."""
        if type(record) is not MessageRecord:
            raise ValidationError("Recovery imports require P4 MessageRecord values")
        try:
            snapshot = MessageRecord.from_dict(record.to_dict())
        except (ValidationError, ValueError, TypeError, RecursionError):
            raise ValidationError("Recovery record is invalid") from None
        owner = uuid.UUID(self.scope.account_id)
        if not snapshot.belongs_to(owner):
            raise AccountScopeError("Recovery message does not belong to the bound account")
        if set(snapshot.extensions) != {P2_ENVELOPE_EXTENSION}:
            raise ValidationError("Recovery record lacks the supported lossless P2 envelope namespace")
        archived = snapshot.extensions[P2_ENVELOPE_EXTENSION]
        if (type(archived) is not dict or set(archived) != {"format_version", "server_url", "account_id", "message_out"}
                or type(archived["format_version"]) is not int or archived["format_version"] != _CODEC_VERSION):
            raise ValidationError("Recovery envelope format is unsupported")
        if archived["server_url"] != self.scope.server_url:
            raise AccountScopeError("Recovery source server does not match the bound P2 server")
        if archived["account_id"] != self.scope.account_id:
            raise AccountScopeError("Recovery source account does not match the bound P2 account")
        if not isinstance(archived["message_out"], Mapping):
            raise ValidationError("Recovery envelope must contain a MessageOut object")
        try:
            envelope = MessageEnvelope.from_message_out(archived["message_out"])
        except EnvelopeValidationError:
            raise ValidationError("Recovery envelope contains invalid MessageOut data") from None
        expected = self.encode_message(envelope)
        if not expected.content_equals(snapshot):
            raise ValidationError("Recovery record projections disagree with its archived envelope")
        return envelope

    @contextmanager
    def _transaction(self, *, write=False):
        try:
            if self.transaction_guard is not None:
                self.transaction_guard()
            with closing(self.database.connect()) as connection:
                with connection:
                    connection.execute("BEGIN IMMEDIATE" if write else "BEGIN DEFERRED")
                    if self.recovery_grant is not None:
                        self.recovery_grant.begin(connection, write)
                    yield connection
                    if self.transaction_guard is not None:
                        self.transaction_guard()
                    if self.archive is not None:
                        self.archive.grant.check()
                    if self.recovery_grant is not None:
                        self.recovery_grant.finish(connection, write)
        except ArchiveError:
            raise BackupCryptoError("Archive authentication failed") from None
        except (sqlite3.Error, LocalDatabaseError):
            raise RepositoryTransactionError("P2 recovery repository transaction failed") from None

    def _read_map(self, connection, identifiers):
        result = {}
        for start in range(0, len(identifiers), _CHUNK_SIZE):
            chunk = identifiers[start:start + _CHUNK_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            for identifier, raw in connection.execute(
                "SELECT message_id,raw_json FROM envelopes WHERE server_url=? AND account_id=? "
                f"AND message_id IN ({placeholders})", (self.scope.server_url, self.scope.account_id, *chunk),
            ):
                result[identifier] = restore_message(self.scope, identifier, raw)
        return result

    def snapshot_size(self, owner_id):
        """Return the row count and a lower bound of the snapshot bytes without loading the rows."""
        self._owner(owner_id)
        with self._transaction() as connection:
            return tuple(connection.execute(
                "SELECT COUNT(*),COALESCE(SUM(length(raw_json)),0) FROM envelopes WHERE server_url=? AND account_id=?",
                (self.scope.server_url, self.scope.account_id)).fetchone())

    def _snapshot_filter(self, connection):
        """Received messages are stored before any trust check, so narrow by what this device knows.

        "restored" keeps messages sent to others, verified, archived or restored by the user.
        "verified" drops the restored ones too, since an older backup may itself hold junk.
        """
        if self.selection == "all":
            return "", ()
        conditions = ["(e.sender_id=? AND e.recipient_id<>?)",
                      "e.message_id IN (SELECT message_id FROM message_states WHERE server_url=? AND account_id=? "
                      "AND verification_state='verified')"]
        scope = self.scope.server_url, self.scope.account_id
        values = [self.scope.account_id] * 2 + [*scope]
        for table in ("encrypted_history", "restored_messages")[:2 if self.selection == "restored" else 1]:
            if connection.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (table,)).fetchone():
                conditions.append(f"e.message_id IN (SELECT message_id FROM {table} WHERE server_url=? AND account_id=?)")
                values += scope
        return "AND (" + " OR ".join(conditions) + ") ", tuple(values)

    def _mark_restored(self, connection, identifiers):
        connection.execute("""CREATE TABLE IF NOT EXISTS restored_messages (
            server_url TEXT NOT NULL, account_id TEXT NOT NULL, message_id TEXT NOT NULL,
            PRIMARY KEY (server_url,account_id,message_id),
            FOREIGN KEY (server_url,account_id,message_id)
                REFERENCES envelopes(server_url,account_id,message_id) ON DELETE CASCADE)""")
        connection.executemany("INSERT OR IGNORE INTO restored_messages VALUES (?,?,?)",
                               [(self.scope.server_url, self.scope.account_id, item) for item in identifiers])

    def _export_copy(self, connection, item):
        envelope = self.decode_message(item)
        try:
            return attach_archive(item, self.archive.export(connection, envelope))
        except ArchiveOmitted:
            self.omitted.add(envelope.id)
            return item

    def snapshot_messages(self, owner_id):
        self._owner(owner_id)
        self.omitted.clear()
        with self._transaction() as connection:
            condition, values = self._snapshot_filter(connection)
            result = [self.encode_message(restore_message(self.scope, identifier, raw)) for identifier, raw in connection.execute(
                "SELECT e.message_id,e.raw_json FROM envelopes e WHERE e.server_url=? AND e.account_id=? "
                + condition + "ORDER BY e.created_at_us,e.message_id",
                (self.scope.server_url, self.scope.account_id, *values),
            )]
            if self.archive is not None:
                result = [self._export_copy(connection, item) for item in result]
        return sorted(result, key=lambda item: (item.created_at, str(item.id)))

    def get_messages_by_ids(self, owner_id, message_ids):
        self._owner(owner_id)
        if isinstance(message_ids, (str, bytes, Mapping)):
            raise ValidationError("Recovery message IDs must be an iterable of UUIDs")
        try:
            identifiers = list(dict.fromkeys(str(_identifier(value)) for value in message_ids))
        except TypeError:
            raise ValidationError("Recovery message IDs must be an iterable of UUIDs") from None
        if not identifiers:
            return {}
        with self._transaction() as connection:
            return {uuid.UUID(identifier): self.encode_message(envelope)
                    for identifier, envelope in self._read_map(connection, identifiers).items()}

    def _checkpoint(self, checkpoint):
        if checkpoint is None:
            return None
        if type(checkpoint) is not SyncCheckpoint:
            raise ValidationError("Recovery checkpoint must be a P4 SyncCheckpoint")
        self._owner(checkpoint.owner_id)
        try:
            return SyncCheckpoint(
                checkpoint.owner_id, _text(checkpoint.source_name),
                _text(checkpoint.cursor, allow_empty=True) if checkpoint.cursor is not None else None,
                checkpoint.updated_at, checkpoint.is_complete_history,
            )
        except (ValidationError, ValueError, TypeError, OverflowError):
            raise ValidationError("Recovery checkpoint is invalid") from None

    def import_messages_atomic(self, owner_id, messages, *, dry_run=False, checkpoint=None):
        self._owner(owner_id)
        if type(dry_run) is not bool:
            raise ValidationError("Recovery dry_run must be a bool")
        checkpoint = self._checkpoint(checkpoint)
        if isinstance(messages, (str, bytes, Mapping)):
            raise ValidationError("Recovery messages must be an iterable of MessageRecord values")
        try:
            records = tuple(messages)
        except TypeError:
            raise ValidationError("Recovery messages must be an iterable of MessageRecord values") from None
        self.omitted.clear()
        unique, conflicts, batch_duplicates = {}, [], 0
        copies = {}
        for record in records:
            record, blob = split_archive(record)
            envelope = self.decode_message(record)
            if copies.setdefault(envelope.id, blob) != blob:
                raise ValidationError("Conflicting archive copies")
            if blob is not None and self.archive is None:
                raise BackupKeyError("Archive unlock required")
            previous = unique.get(envelope.id)
            if previous is None:
                unique[envelope.id] = envelope
            else:
                differences = previous.differing_fields(envelope)
                if differences:
                    conflicts.append(MessageConflict(uuid.UUID(envelope.id), "duplicate_in_batch", differences))
                else:
                    batch_duplicates += 1
        if conflicts:
            raise MessageConflictError(tuple(conflicts))
        with self._transaction(write=not dry_run) as connection:
            if connection.execute("SELECT 1 FROM accounts WHERE server_url=? AND account_id=?",
                                  (self.scope.server_url, self.scope.account_id)).fetchone() is None:
                raise RepositoryTransactionError("Local recovery account has not been initialized")
            existing = self._read_map(connection, list(unique))
            conflicts = [MessageConflict(uuid.UUID(identifier), "local_repository", differences)
                         for identifier, envelope in existing.items()
                         if (differences := envelope.differing_fields(unique[identifier]))]
            if conflicts:
                raise MessageConflictError(tuple(conflicts))
            if not dry_run:
                repository = MessageRepository(self.database, self.scope)
                try:
                    for identifier, envelope in unique.items():
                        if identifier not in existing:
                            repository.save_message_in_transaction(connection, envelope)
                except P2ConflictError as error:
                    raise MessageConflictError(tuple(MessageConflict(uuid.UUID(item.message_id), "local_repository",
                                                     item.differing_fields) for item in error.conflicts)) from None
                self._mark_restored(connection, unique)
                if checkpoint is not None:
                    connection.execute(
                        "INSERT INTO sync_checkpoints (server_url,account_id,source_name,cursor,updated_at,is_complete_history) "
                        "VALUES (?,?,?,?,?,?) ON CONFLICT (server_url,account_id,source_name) DO UPDATE SET "
                        "cursor=excluded.cursor,updated_at=excluded.updated_at,is_complete_history=excluded.is_complete_history",
                        (self.scope.server_url, self.scope.account_id, checkpoint.source_name, checkpoint.cursor,
                         format_timestamp_utc(checkpoint.updated_at), int(checkpoint.is_complete_history)),
                    )
            for identifier, blob in copies.items():
                if blob is not None:
                    try:
                        self.archive.import_record(connection, unique[identifier], blob, dry_run=dry_run)
                    except ArchiveOmitted:
                        self.omitted.add(identifier)
        return BatchImportResult(len(unique) - len(existing), batch_duplicates + len(existing), dry_run=dry_run)

    def get_sync_checkpoint(self, owner_id, source_name):
        self._owner(owner_id)
        source = _text(source_name)
        with self._transaction() as connection:
            row = connection.execute(
                "SELECT cursor,updated_at,is_complete_history FROM sync_checkpoints "
                "WHERE server_url=? AND account_id=? AND source_name=?",
                (self.scope.server_url, self.scope.account_id, source),
            ).fetchone()
            if row is None:
                return None
            try:
                checkpoint = SyncCheckpoint(uuid.UUID(self.scope.account_id), source, row[0], row[1], bool(row[2]))
                return self._checkpoint(checkpoint)
            except ValidationError:
                raise RepositoryTransactionError("Stored P2 recovery checkpoint is invalid") from None
