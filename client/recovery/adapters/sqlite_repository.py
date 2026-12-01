"""SQLite reference implementation of MessageRepository for P4 testing and demo.

Note: This is a standalone reference adapter for P4 verification and CLI demos,
not a mandated production database design for Member 2 (P2).
"""

from __future__ import annotations

import json
import sqlite3
import uuid
from collections.abc import Sequence
from pathlib import Path

from client.recovery.errors import (
    AccountScopeError,
    MessageConflictError,
    RecoveryError,
    RepositoryTransactionError,
    ValidationError,
)
from client.recovery.models import (
    BatchImportResult,
    MessageConflict,
    MessageRecord,
    SyncCheckpoint,
    canonical_json_str,
    format_timestamp_utc,
    normalize_uuid,
)

_ID_CHUNK_SIZE = 500


class SQLiteMessageRepository:
    """Transactional SQLite adapter implementing the MessageRepository protocol."""

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self._db_path = str(db_path)
        if self._db_path != ":memory:":
            Path(self._db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self._db_path, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        try:
            self._conn.execute("PRAGMA foreign_keys = ON")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    owner_id TEXT NOT NULL,
                    id TEXT NOT NULL,
                    sender_id TEXT NOT NULL,
                    recipient_id TEXT NOT NULL,
                    ciphertext TEXT NOT NULL,
                    nonce TEXT NULL,
                    created_at TEXT NOT NULL,
                    extensions_json TEXT NOT NULL,
                    PRIMARY KEY (owner_id, id)
                )
                """
            )
            self._conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_messages_owner_created_id
                ON messages (owner_id, created_at, id)
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS sync_checkpoints (
                    owner_id TEXT NOT NULL,
                    source_name TEXT NOT NULL,
                    cursor TEXT NULL,
                    updated_at TEXT NOT NULL,
                    is_complete_history INTEGER NOT NULL DEFAULT 1,
                    PRIMARY KEY (owner_id, source_name)
                )
                """
            )
            checkpoint_cols = {
                row["name"]
                for row in self._conn.execute("PRAGMA table_info(sync_checkpoints)").fetchall()
            }
            if "is_complete_history" not in checkpoint_cols:
                self._conn.execute(
                    "ALTER TABLE sync_checkpoints ADD COLUMN is_complete_history INTEGER NOT NULL DEFAULT 1"
                )
        except sqlite3.Error as exc:
            raise RepositoryTransactionError(f"Failed to initialize SQLite schema: {exc}") from exc

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        if self._conn is not None:
            self._conn.close()
            self._conn = None  # type: ignore[assignment]

    def __enter__(self) -> SQLiteMessageRepository:
        return self

    def __exit__(self, exc_type: object, exc: object, tb: object) -> None:
        self.close()

    def _require_conn(self) -> sqlite3.Connection:
        if self._conn is None:
            raise RepositoryTransactionError("SQLite repository connection is closed")
        return self._conn

    @staticmethod
    def _row_to_message(row: sqlite3.Row) -> MessageRecord:
        try:
            extensions = json.loads(row["extensions_json"])
        except json.JSONDecodeError as exc:
            raise ValidationError(f"Corrupted extensions_json in SQLite row {row['id']}: {exc}") from exc
        return MessageRecord(
            id=row["id"],
            sender_id=row["sender_id"],
            recipient_id=row["recipient_id"],
            ciphertext=row["ciphertext"],
            nonce=row["nonce"],
            created_at=row["created_at"],
            extensions=extensions,
        )

    def _fetch_existing_map(
        self,
        conn: sqlite3.Connection,
        owner_str: str,
        message_ids: Sequence[str],
    ) -> dict[uuid.UUID, MessageRecord]:
        existing: dict[uuid.UUID, MessageRecord] = {}
        for i in range(0, len(message_ids), _ID_CHUNK_SIZE):
            chunk = message_ids[i : i + _ID_CHUNK_SIZE]
            placeholders = ",".join("?" for _ in chunk)
            rows = conn.execute(
                f"""
                SELECT id, sender_id, recipient_id, ciphertext, nonce, created_at, extensions_json
                FROM messages
                WHERE owner_id = ? AND id IN ({placeholders})
                """,
                (owner_str, *chunk),
            ).fetchall()
            for row in rows:
                msg = self._row_to_message(row)
                existing[msg.id] = msg
        return existing

    def _insert_row(self, conn: sqlite3.Connection, owner_str: str, msg: MessageRecord) -> None:
        conn.execute(
            """
            INSERT INTO messages (
                owner_id, id, sender_id, recipient_id, ciphertext, nonce, created_at, extensions_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                owner_str,
                str(msg.id),
                str(msg.sender_id),
                str(msg.recipient_id),
                msg.ciphertext,
                msg.nonce,
                format_timestamp_utc(msg.created_at),
                canonical_json_str(msg.extensions),
            ),
        )

    def snapshot_messages(self, owner_id: uuid.UUID) -> list[MessageRecord]:
        """Return a transactionally consistent snapshot of messages for owner_id."""
        owner_uuid = normalize_uuid(owner_id, "owner_id")
        owner_str = str(owner_uuid)
        conn = self._require_conn()

        try:
            conn.execute("BEGIN DEFERRED")
            rows = conn.execute(
                """
                SELECT id, sender_id, recipient_id, ciphertext, nonce, created_at, extensions_json
                FROM messages
                WHERE owner_id = ?
                ORDER BY created_at ASC, id ASC
                """,
                (owner_str,),
            ).fetchall()
            conn.execute("COMMIT")
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise RepositoryTransactionError(f"Failed to snapshot messages: {exc}") from exc

        result: list[MessageRecord] = []
        for row in rows:
            msg = self._row_to_message(row)
            if not msg.belongs_to(owner_uuid):
                raise AccountScopeError(
                    f"Stored message {msg.id} does not belong to account {owner_uuid}"
                )
            result.append(msg)
        result.sort(key=lambda m: (m.created_at, str(m.id)))
        return result

    def get_messages_by_ids(
        self,
        owner_id: uuid.UUID,
        message_ids: Sequence[uuid.UUID],
    ) -> dict[uuid.UUID, MessageRecord]:
        """Retrieve existing messages for owner_id matching message_ids."""
        owner_uuid = normalize_uuid(owner_id, "owner_id")
        owner_str = str(owner_uuid)
        id_strs = [str(normalize_uuid(mid, "message_id")) for mid in message_ids]
        if not id_strs:
            return {}
        conn = self._require_conn()
        try:
            conn.execute("BEGIN DEFERRED")
            existing = self._fetch_existing_map(conn, owner_str, id_strs)
            conn.execute("COMMIT")
            return existing
        except sqlite3.Error as exc:
            self._safe_rollback(conn)
            raise RepositoryTransactionError(f"Failed to query messages by ID: {exc}") from exc

    def save_messages(
        self,
        owner_id: uuid.UUID,
        messages: Sequence[MessageRecord],
    ) -> BatchImportResult:
        """Convenience wrapper to atomically save messages into the repository."""
        return self.import_messages_atomic(owner_id, messages, dry_run=False)

    def import_messages_atomic(
        self,
        owner_id: uuid.UUID,
        messages: Sequence[MessageRecord],
        *,
        dry_run: bool = False,
        checkpoint: SyncCheckpoint | None = None,
    ) -> BatchImportResult:
        """Validate, deduplicate, and atomically import messages (and optional checkpoint)."""
        owner_uuid = normalize_uuid(owner_id, "owner_id")
        owner_str = str(owner_uuid)
        if checkpoint is not None and checkpoint.owner_id != owner_uuid:
            raise AccountScopeError("Sync checkpoint owner_id does not match target account")

        deduped_batch: dict[uuid.UUID, MessageRecord] = {}
        conflicts: list[MessageConflict] = []
        batch_duplicates = 0

        for msg in messages:
            if not isinstance(msg, MessageRecord):
                raise ValidationError("All items passed to import_messages_atomic must be MessageRecord")
            if not msg.belongs_to(owner_uuid):
                raise AccountScopeError(
                    f"Message {msg.id} does not belong to account {owner_uuid}"
                )
            previous = deduped_batch.get(msg.id)
            if previous is None:
                deduped_batch[msg.id] = msg
            elif previous.content_equals(msg):
                batch_duplicates += 1
            else:
                conflicts.append(
                    MessageConflict(
                        message_id=msg.id,
                        source="duplicate_in_batch",
                        differing_fields=previous.differing_fields(msg),
                    )
                )

        if conflicts:
            raise MessageConflictError(tuple(conflicts))

        conn = self._require_conn()
        begin_stmt = "BEGIN DEFERRED" if dry_run else "BEGIN IMMEDIATE"
        try:
            conn.execute(begin_stmt)
            existing_map = self._fetch_existing_map(
                conn,
                owner_str,
                [str(mid) for mid in deduped_batch.keys()],
            )

            to_insert: list[MessageRecord] = []
            repo_skipped = 0
            for mid, msg in deduped_batch.items():
                existing = existing_map.get(mid)
                if existing is None:
                    to_insert.append(msg)
                elif existing.content_equals(msg):
                    repo_skipped += 1
                else:
                    conflicts.append(
                        MessageConflict(
                            message_id=mid,
                            source="local_repository",
                            differing_fields=existing.differing_fields(msg),
                        )
                    )

            if conflicts:
                self._safe_rollback(conn)
                raise MessageConflictError(tuple(conflicts))

            total_skipped = batch_duplicates + repo_skipped
            if dry_run:
                self._safe_rollback(conn)
                return BatchImportResult(
                    inserted=len(to_insert),
                    skipped=total_skipped,
                    conflicts=(),
                    dry_run=True,
                )

            for msg in to_insert:
                self._insert_row(conn, owner_str, msg)

            if checkpoint is not None:
                conn.execute(
                    """
                    INSERT INTO sync_checkpoints (
                        owner_id, source_name, cursor, updated_at, is_complete_history
                    )
                    VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT(owner_id, source_name) DO UPDATE SET
                        cursor = excluded.cursor,
                        updated_at = excluded.updated_at,
                        is_complete_history = excluded.is_complete_history
                    """,
                    (
                        owner_str,
                        checkpoint.source_name,
                        checkpoint.cursor,
                        format_timestamp_utc(checkpoint.updated_at),
                        1 if checkpoint.is_complete_history else 0,
                    ),
                )

            conn.execute("COMMIT")
            return BatchImportResult(
                inserted=len(to_insert),
                skipped=total_skipped,
                conflicts=(),
                dry_run=False,
            )
        except RecoveryError:
            self._safe_rollback(conn)
            raise
        except Exception as exc:
            self._safe_rollback(conn)
            raise RepositoryTransactionError(f"SQLite atomic import failed: {exc}") from exc

    def get_sync_checkpoint(self, owner_id: uuid.UUID, source_name: str) -> SyncCheckpoint | None:
        """Retrieve the persisted sync checkpoint for owner_id and source_name."""
        owner_uuid = normalize_uuid(owner_id, "owner_id")
        if not isinstance(source_name, str) or not source_name.strip():
            raise ValidationError("source_name must be a non-empty string")
        conn = self._require_conn()
        try:
            row = conn.execute(
                """
                SELECT owner_id, source_name, cursor, updated_at, is_complete_history
                FROM sync_checkpoints
                WHERE owner_id = ? AND source_name = ?
                """,
                (str(owner_uuid), source_name.strip()),
            ).fetchone()
        except sqlite3.Error as exc:
            raise RepositoryTransactionError(f"Failed to query sync checkpoint: {exc}") from exc

        if row is None:
            return None
        return SyncCheckpoint(
            owner_id=row["owner_id"],
            source_name=row["source_name"],
            cursor=row["cursor"],
            updated_at=row["updated_at"],
            is_complete_history=bool(row["is_complete_history"]),
        )

    @staticmethod
    def _safe_rollback(conn: sqlite3.Connection) -> None:
        try:
            if conn.in_transaction:
                conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass
