"""Transactional, scope/device-bound Outbox using the existing version 2 schema.

Sequence is decimal TEXT for uint64. BEGIN IMMEDIATE serializes tuple/id checks
and claims across connections, without rewriting migrations or legacy frames.
There is at most one unconfirmed attempted item per peer/device/session for a
local device. Uncorrelated server errors cannot settle any item. Only an exact
Sender Echo establishes STORED; a successful socket write remains SENDING.
"""

import sqlite3
from contextlib import closing
from dataclasses import dataclass
from enum import StrEnum

from client.application.context import ApplicationContractError, ContextStamp
from client.application.messaging_events import EncryptedFramePrepared
from client.domain.context import AccountScope, normalize_uuid
from client.domain.echo import EchoReceipt, EchoStatus
from client.domain.message_metadata import utc_microseconds
from client.domain.message_metadata import normalize_session_id
from client.integrations.outbox_frames import inspect_frame, inspect_prepared, parse_outgoing
from client.integrations.echo_frames import route_echo
from client.storage.database import LocalDatabase
from client.storage.migrations import LocalDatabaseError
from client.storage.messages import MessageConflictError, MessageRepository
from client.storage.revocations import check_delivery


class OutboxStorageError(LocalDatabaseError):
    def __init__(self):
        super().__init__("Outbox data could not be read or saved")


class OutboxConflictError(OutboxStorageError):
    def __init__(self):
        LocalDatabaseError.__init__(self, "Outbox identity has conflicting encrypted content")


class OutboxState(StrEnum):
    PENDING = "pending"
    SENDING = "sending"
    STORED = "stored"
    UNKNOWN = "unknown"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass(frozen=True, slots=True, repr=False)
class OutboxRecord:
    scope: AccountScope
    local_id: str
    sender_device_id: str
    peer_id: str
    recipient_device_id: str
    session_id: str
    sequence: int
    frame_json: str
    state: OutboxState
    attempt_count: int
    last_error_code: str | None
    server_message_id: str | None = None

    def prepared_for(self, context: ContextStamp):
        if (type(context) is not ContextStamp or context.scope != self.scope
                or context.device_id != self.sender_device_id):
            raise ApplicationContractError("Outbox item belongs to a different account or device")
        return EncryptedFramePrepared(context, self.session_id, self.peer_id, self.recipient_device_id, self.frame_json)


@dataclass(frozen=True, slots=True, repr=False)
class OutboxListItem:
    local_id: str
    peer_id: str
    recipient_device_id: str
    session_id: str | None
    state: OutboxState
    attempt_count: int
    server_message_id: str | None


def _id(value):
    try:
        return normalize_uuid(value)
    except ValueError:
        raise ApplicationContractError("Outbox identifiers must be UUIDs") from None


@dataclass(frozen=True)
class OutboxRepository:
    database: LocalDatabase
    scope: AccountScope
    stop_root: object = None

    def list_items(self, sender_device_id, *, limit=100):
        sender = _id(sender_device_id)
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ApplicationContractError("Outbox list limit must be between one and 100")
        with closing(self.database.connect()) as connection:
            try:
                # Presentation reads metadata only. Retry still uses get/claim's
                # full encrypted-frame validation; legacy null sessions remain
                # visible without being silently rewritten or made resendable.
                return tuple(OutboxListItem(_id(row[0]), _id(row[1]), _id(row[2]), normalize_session_id(row[3]),
                                           OutboxState(row[4]), row[5], _id(row[6]) if row[6] is not None else None)
                             for row in connection.execute(
                    "SELECT local_id,peer_id,recipient_device_id,session_id,state,attempt_count,server_message_id "
                    "FROM outbox WHERE server_url=? AND account_id=? AND sender_device_id=? "
                    "ORDER BY created_at_us DESC,local_id DESC LIMIT ?",
                    (self.scope.server_url, self.scope.account_id, sender, limit),
                ))
            except (sqlite3.Error, ValueError):
                raise OutboxStorageError() from None

    def _restore(self, row):
        if row is None:
            return None
        try:
            sender, local_id = _id(row["sender_device_id"]), _id(row["local_id"])
            metadata = inspect_frame(self.scope, sender, row["frame_json"])
            if (row["server_url"], row["account_id"], row["peer_id"], row["recipient_device_id"],
                    row["session_id"], row["sequence"], row["version"], row["type"]) != (
                    self.scope.server_url, self.scope.account_id, metadata.peer_id, metadata.recipient_device_id,
                    metadata.session_id, str(metadata.sequence), 2, "message"):
                raise ValueError
            return OutboxRecord(self.scope, local_id, sender, metadata.peer_id, metadata.recipient_device_id,
                                metadata.session_id, metadata.sequence, row["frame_json"], OutboxState(row["state"]),
                                row["attempt_count"], row["last_error_code"], row["server_message_id"])
        except (ApplicationContractError, ValueError, TypeError):
            raise OutboxStorageError() from None

    def _select(self, connection, local_id, sender):
        return connection.execute("SELECT * FROM outbox WHERE server_url=? AND account_id=? AND local_id=? AND sender_device_id=?",
                                  (self.scope.server_url, self.scope.account_id, local_id, sender)).fetchone()

    def get(self, local_id, sender_device_id):
        local_id, sender = _id(local_id), _id(sender_device_id)
        with closing(self.database.connect()) as connection:
            try:
                return self._restore(self._select(connection, local_id, sender))
            except sqlite3.Error:
                raise OutboxStorageError() from None

    def enqueue(self, local_id, prepared: EncryptedFramePrepared):
        local_id = _id(local_id)
        metadata = inspect_prepared(prepared)
        if prepared.context.scope != self.scope:
            raise ApplicationContractError("Outbox account does not match the prepared frame")
        sender = prepared.context.device_id
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    check_delivery(connection, self.scope, sender, metadata.peer_id, metadata.recipient_device_id, stop_root=self.stop_root)
                    previous = connection.execute("SELECT * FROM outbox WHERE server_url=? AND account_id=? AND local_id=?",
                                                  (self.scope.server_url, self.scope.account_id, local_id)).fetchone()
                    if previous is not None:
                        if previous["sender_device_id"] != sender or previous["frame_json"] != prepared.raw_frame:
                            raise OutboxConflictError()
                        return self._restore(previous)
                    collision = connection.execute(
                        "SELECT 1 FROM outbox WHERE server_url=? AND account_id=? AND sender_device_id=? "
                        "AND recipient_device_id=? AND session_id=? AND sequence=?",
                        (self.scope.server_url, self.scope.account_id, sender, metadata.recipient_device_id,
                         metadata.session_id, str(metadata.sequence)),
                    ).fetchone()
                    if collision is not None:
                        raise OutboxConflictError()
                    device = connection.execute("SELECT status FROM local_devices WHERE server_url=? AND account_id=? AND device_id=?",
                                                (self.scope.server_url, self.scope.account_id, sender)).fetchone()
                    if device is None or device[0] != "active":
                        raise OutboxStorageError()
                    connection.execute("INSERT OR IGNORE INTO conversations (server_url, account_id, peer_id) VALUES (?, ?, ?)",
                                       (self.scope.server_url, self.scope.account_id, metadata.peer_id))
                    timestamp = connection.execute("SELECT strftime('%Y-%m-%dT%H:%M:%fZ', 'now')").fetchone()[0]
                    connection.execute(
                        """INSERT INTO outbox (server_url, account_id, local_id, peer_id, sender_device_id,
                            recipient_device_id, sequence, type, version, frame_json, session_id, created_at, created_at_us)
                            VALUES (?, ?, ?, ?, ?, ?, ?, 'message', 2, ?, ?, ?, ?)""",
                        (self.scope.server_url, self.scope.account_id, local_id, metadata.peer_id, sender, metadata.recipient_device_id,
                         str(metadata.sequence), prepared.raw_frame, metadata.session_id, timestamp, utc_microseconds(timestamp)),
                    )
                    result = self._restore(self._select(connection, local_id, sender))
                return result
            except sqlite3.Error:
                raise OutboxStorageError() from None

    def claim(self, local_id, sender_device_id, *, replay=False):
        """Durably record an attempt BEFORE a socket write; None means blocked."""
        local_id, sender = _id(local_id), _id(sender_device_id)
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    row = self._select(connection, local_id, sender)
                    if row is None or row["state"] not in ("pending", "unknown"):
                        return None
                    self._restore(row)
                    check_delivery(connection, self.scope, sender, row["peer_id"], row["recipient_device_id"], replay=replay, stop_root=self.stop_root)
                    # Retain uncertainty and ordering within this session without
                    # letting an unavailable peer stop unrelated deliveries.
                    blocked = connection.execute(
                        "SELECT 1 FROM outbox WHERE server_url=? AND account_id=? AND sender_device_id=? "
                        "AND peer_id=? AND recipient_device_id=? AND session_id=? "
                        "AND local_id<>? AND state IN ('sending','unknown') AND attempt_count>0 LIMIT 1",
                        (self.scope.server_url, self.scope.account_id, sender, row["peer_id"],
                         row["recipient_device_id"], row["session_id"], local_id),
                    ).fetchone()
                    if blocked:
                        return None
                    device = connection.execute("SELECT status FROM local_devices WHERE server_url=? AND account_id=? AND device_id=?",
                                                (self.scope.server_url, self.scope.account_id, sender)).fetchone()
                    if device is None or device[0] != "active":
                        raise OutboxStorageError()
                    connection.execute("UPDATE outbox SET state='sending', attempt_count=attempt_count+1, last_error_code=NULL, "
                                       "updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE server_url=? AND account_id=? AND local_id=?",
                                       (self.scope.server_url, self.scope.account_id, local_id))
                    result = self._restore(self._select(connection, local_id, sender))
                return result
            except sqlite3.Error:
                raise OutboxStorageError() from None

    def mark_unknown(self, local_id, sender_device_id, attempt, *, reason="send_unknown"):
        local_id, sender = _id(local_id), _id(sender_device_id)
        if reason not in ("send_unknown", "confirmation_timeout", "interrupted") or type(attempt) is not int or attempt < 1:
            raise ApplicationContractError("Outbox attempt and failure code are invalid")
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("UPDATE outbox SET state='unknown', last_error_code=?, "
                                       "updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE server_url=? AND account_id=? "
                                       "AND local_id=? AND sender_device_id=? AND state='sending' AND attempt_count=?",
                                       (reason, self.scope.server_url, self.scope.account_id, local_id, sender, attempt))
                    result = self._restore(self._select(connection, local_id, sender))
                return result
            except sqlite3.Error:
                raise OutboxStorageError() from None

    def recover_interrupted(self, sender_device_id):
        """Only after the previous connection/owner is stopped; never resends."""
        sender = _id(sender_device_id)
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    result = connection.execute("UPDATE outbox SET state='unknown', last_error_code='interrupted', "
                                                "updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') "
                                                "WHERE server_url=? AND account_id=? AND sender_device_id=? AND state='sending'",
                                                (self.scope.server_url, self.scope.account_id, sender)).rowcount
                return result
            except sqlite3.Error:
                raise OutboxStorageError() from None

    def confirm_echo(self, sender_device_id, raw_frame):
        """Match every protected field, then save envelope + STORED atomically.

        No active crypto session or private key is needed. Metadata id/time is
        structurally checked and kept outside the protected-content comparison.
        No DB access for irrelevant/incoming/control/malformed frames.
        """
        sender = _id(sender_device_id)
        routed = route_echo(self.scope, sender, raw_frame)
        if routed.status != EchoStatus.CANDIDATE:
            return EchoReceipt(routed.status)
        header, envelope = routed.protected.header, routed.envelope
        timestamp = envelope.to_message_out()["created_at"]
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    rows = connection.execute(
                        "SELECT * FROM outbox WHERE server_url=? AND account_id=? AND sender_device_id=? "
                        "AND recipient_device_id=? AND session_id=? AND sequence=?",
                        (self.scope.server_url, self.scope.account_id, sender, header.recipient_device_id,
                         header.session_id, str(header.sequence)),
                    ).fetchall()
                    if not rows:
                        return EchoReceipt(EchoStatus.NOT_FOUND)
                    if len(rows) != 1:
                        return EchoReceipt(EchoStatus.CONFLICT)
                    row = self._restore(rows[0])
                    original = parse_outgoing(self.scope, sender, row.frame_json)
                    if original.to_dict() != routed.protected.to_dict():
                        return EchoReceipt(EchoStatus.MISMATCH, row.local_id)
                    if row.attempt_count < 1:
                        return EchoReceipt(EchoStatus.NOT_ATTEMPTED, row.local_id)
                    if row.state not in (OutboxState.SENDING, OutboxState.UNKNOWN, OutboxState.STORED):
                        return EchoReceipt(EchoStatus.NOT_CONFIRMABLE, row.local_id)
                    if row.server_message_id is not None and row.server_message_id != envelope.id:
                        return EchoReceipt(EchoStatus.CONFLICT, row.local_id)
                    used_id = connection.execute("SELECT 1 FROM outbox WHERE server_url=? AND account_id=? "
                                                 "AND server_message_id=? AND local_id<>? LIMIT 1",
                                                 (self.scope.server_url, self.scope.account_id, envelope.id, row.local_id)).fetchone()
                    if used_id is not None:
                        return EchoReceipt(EchoStatus.CONFLICT, row.local_id)
                    try:
                        MessageRepository(self.database, self.scope).save_message_in_transaction(connection, envelope)
                    except MessageConflictError:
                        return EchoReceipt(EchoStatus.CONFLICT, row.local_id)
                    if row.state != OutboxState.STORED:
                        connection.execute("UPDATE outbox SET state='stored', server_message_id=?, last_error_code=NULL, "
                                           "updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') "
                                           "WHERE server_url=? AND account_id=? AND local_id=? AND sender_device_id=?",
                                           (envelope.id, self.scope.server_url, self.scope.account_id, row.local_id, sender))
                    receipt = EchoReceipt(EchoStatus.DUPLICATE if row.state == OutboxState.STORED else EchoStatus.CONFIRMED,
                                          row.local_id, envelope.id, timestamp)
                return receipt
            except sqlite3.Error:
                raise OutboxStorageError() from None
