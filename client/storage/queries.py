"""Scoped local reads and newest-first keyset pagination.

Cursor positions use (created_at_us, message_id), never timestamp spelling or
sequence. A first-page rowid ceiling excludes subsequently appended envelopes,
including backdated history imports. Cursors are temporary browsing positions,
not durable recovery checkpoints; deleting/changing an anchor or rebuilding the
database requires restarting the query. All SQL independently enforces scope.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import sqlite3
from collections.abc import Iterable
from contextlib import closing
from dataclasses import dataclass
from typing import Any

from client.domain.context import AccountScope, normalize_uuid
from client.domain.message_metadata import normalize_session_id
from client.domain.messages import MessageEnvelope
from client.storage.database import LocalDatabase
from client.storage.messages import MessageStorageError, restore_message

MAX_PAGE_SIZE = 200
DEFAULT_PAGE_SIZE = 50
_MAX_CURSOR_CHARS = 4096


class QueryValidationError(ValueError):
    """Invalid query/cursor, without reflecting supplied values in diagnostics."""


@dataclass(frozen=True, repr=False)
class MessagePage:
    """Newest-first envelopes; next_cursor is None when this traversal is done."""

    messages: tuple[MessageEnvelope, ...]
    next_cursor: str | None

    @property
    def has_more(self) -> bool:
        return self.next_cursor is not None


@dataclass(frozen=True, repr=False)
class ConversationSummary:
    """Local metadata only; the last envelope is not a plaintext preview."""

    peer_id: str
    peer_username: str | None
    message_count: int
    last_message: MessageEnvelope | None


def _identifier(value: str) -> str:
    try:
        return normalize_uuid(value)
    except ValueError:
        raise QueryValidationError("Query identifiers must be UUIDs") from None


def _cursor_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _invalid_number(value: str) -> None:
    raise ValueError


def _encode_cursor(query: str, ceiling: int, timestamp: int, message_id: str) -> str:
    raw = json.dumps({"v": 1, "query": query, "ceiling": ceiling, "time": timestamp, "id": message_id},
                     sort_keys=True, separators=(",", ":")).encode("utf-8")
    return base64.urlsafe_b64encode(raw).decode("ascii")


def _decode_cursor(cursor: str, query: str) -> tuple[int, int, str]:
    try:
        if type(cursor) is not str or not cursor or len(cursor) > _MAX_CURSOR_CHARS:
            raise ValueError
        raw = base64.b64decode(cursor.encode("ascii"), altchars=b"-_", validate=True)
        if base64.urlsafe_b64encode(raw).decode("ascii") != cursor:
            raise ValueError
        data = json.loads(raw, object_pairs_hook=_cursor_object, parse_constant=_invalid_number)
        if type(data) is not dict or set(data) != {"v", "query", "ceiling", "time", "id"}:
            raise ValueError
        if type(data["v"]) is not int or data["v"] != 1 or data["query"] != query:
            raise ValueError
        if type(data["ceiling"]) is not int or not 1 <= data["ceiling"] <= 2**63 - 1:
            raise ValueError
        if type(data["time"]) is not int or not -(2**63) <= data["time"] <= 2**63 - 1:
            raise ValueError
        if type(data["id"]) is not str or normalize_uuid(data["id"]) != data["id"]:
            raise ValueError
        return data["ceiling"], data["time"], data["id"]
    except (ValueError, TypeError, UnicodeError, binascii.Error, RecursionError, OverflowError):
        raise QueryValidationError("Cursor is invalid or belongs to a different query") from None


@dataclass(frozen=True)
class MessageQueries:
    """Read API bound to one server/account, sharing the existing local database."""

    database: LocalDatabase
    scope: AccountScope

    def _restore_row(self, row: sqlite3.Row) -> MessageEnvelope:
        envelope = restore_message(self.scope, row["message_id"], row["raw_json"])
        payload = envelope.to_message_out()
        try:
            expected = {
                "peer_id": envelope.peer_for(self.scope.account_id),
                "sender_id": envelope.sender_id,
                "recipient_id": envelope.recipient_id,
                "sender_device_id": normalize_uuid(payload["sender_device_id"]) if payload["sender_device_id"] is not None else None,
                "recipient_device_id": normalize_uuid(payload["recipient_device_id"]) if payload["recipient_device_id"] is not None else None,
                "type": payload["type"],
                "session_id": envelope.session_id,
                "created_at_us": envelope.created_at_us,
            }
            if any(row[name] != value for name, value in expected.items()):
                raise ValueError
        except ValueError:
            raise MessageStorageError("Stored message query metadata is inconsistent") from None
        return envelope

    def get_messages_by_ids(self, message_ids: Iterable[str]) -> dict[str, MessageEnvelope]:
        """Return found IDs in requested order, deduplicated and canonicalized."""
        if isinstance(message_ids, (str, bytes)):
            raise QueryValidationError("Message IDs must be an iterable of UUIDs")
        try:
            iterator = iter(message_ids)
        except TypeError:
            raise QueryValidationError("Message IDs must be an iterable of UUIDs") from None
        ids = list(dict.fromkeys(_identifier(value) for value in iterator))
        if not ids:
            return {}
        found = {}
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("BEGIN")
                    for start in range(0, len(ids), 500):
                        chunk = ids[start:start + 500]
                        placeholders = ",".join("?" for _ in chunk)
                        rows = connection.execute(
                            "SELECT * FROM envelopes WHERE server_url = ? AND account_id = ? "
                            f"AND message_id IN ({placeholders})",
                            (self.scope.server_url, self.scope.account_id, *chunk),
                        )
                        for row in rows:
                            found[row["message_id"]] = self._restore_row(row)
            except sqlite3.Error:
                raise MessageStorageError("Local messages could not be read") from None
        return {message_id: found[message_id] for message_id in ids if message_id in found}

    def list_conversations(self) -> tuple[ConversationSummary, ...]:
        """All local conversations, latest message first; empty ones sort last."""
        with closing(self.database.connect()) as connection:
            try:
                rows = connection.execute(
                    """
                    SELECT c.peer_id AS conversation_peer_id, c.peer_username,
                        (SELECT COUNT(*) FROM envelopes counted
                         WHERE counted.server_url = c.server_url AND counted.account_id = c.account_id
                           AND counted.peer_id = c.peer_id) AS message_count,
                        latest.*
                    FROM conversations c
                    LEFT JOIN envelopes latest
                      ON latest.server_url = c.server_url AND latest.account_id = c.account_id
                     AND latest.message_id = (
                        SELECT m.message_id FROM envelopes m
                        WHERE m.server_url = c.server_url AND m.account_id = c.account_id AND m.peer_id = c.peer_id
                        ORDER BY m.created_at_us DESC, m.message_id DESC LIMIT 1
                     )
                    WHERE c.server_url = ? AND c.account_id = ?
                    ORDER BY latest.created_at_us DESC, latest.message_id DESC, c.peer_id ASC
                    """,
                    (self.scope.server_url, self.scope.account_id),
                ).fetchall()
            except sqlite3.Error:
                raise MessageStorageError("Local conversations could not be read") from None
        return tuple(
            ConversationSummary(
                row["conversation_peer_id"], row["peer_username"], row["message_count"],
                self._restore_row(row) if row["message_id"] is not None else None,
            )
            for row in rows
        )

    def list_messages(
        self,
        peer_id: str,
        *,
        device_id: str | None = None,
        session_id: str | None = None,
        message_type: str | None = None,
        limit: int = DEFAULT_PAGE_SIZE,
        cursor: str | None = None,
    ) -> MessagePage:
        """Page through a fixed appended-row range, newest first.

        device_id matches either sender or recipient device. None means no
        device/session/type filter. Page size may change between requests.
        Query fingerprints bind positions, not authorization: SQL always scopes
        and filters independently, and validates the saved anchor before paging.
        """
        peer_id = _identifier(peer_id)
        device_id = _identifier(device_id) if device_id is not None else None
        try:
            session_id = normalize_session_id(session_id)
        except ValueError:
            raise QueryValidationError("Session filter must be a UUIDv4") from None
        if message_type is not None and (type(message_type) is not str or not message_type):
            raise QueryValidationError("Message type filter must be a nonempty string")
        if type(limit) is not int or not 1 <= limit <= MAX_PAGE_SIZE:
            raise QueryValidationError(f"Page size must be an integer between 1 and {MAX_PAGE_SIZE}")
        query = hashlib.sha256(json.dumps(
            [self.scope.server_url, self.scope.account_id, peer_id, device_id, session_id, message_type],
            separators=(",", ":"),
        ).encode("utf-8")).hexdigest()
        position = _decode_cursor(cursor, query) if cursor is not None else None
        where = "server_url = ? AND account_id = ? AND peer_id = ?"
        parameters: list[Any] = [self.scope.server_url, self.scope.account_id, peer_id]
        if device_id is not None:
            where += " AND (sender_device_id = ? OR recipient_device_id = ?)"
            parameters.extend((device_id, device_id))
        if session_id is not None:
            where += " AND session_id = ?"
            parameters.append(session_id)
        if message_type is not None:
            where += " AND type = ?"
            parameters.append(message_type)

        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("BEGIN")
                    maximum = connection.execute(
                        "SELECT COALESCE(MAX(rowid), 0) FROM envelopes WHERE server_url = ? AND account_id = ?",
                        (self.scope.server_url, self.scope.account_id),
                    ).fetchone()[0]
                    ceiling = position[0] if position else maximum
                    if position:
                        _, timestamp, message_id = position
                        anchor = connection.execute(
                            f"SELECT 1 FROM envelopes WHERE {where} AND rowid <= ? "
                            "AND created_at_us = ? AND message_id = ?",
                            (*parameters, ceiling, timestamp, message_id),
                        ).fetchone()
                        if ceiling > maximum or anchor is None:
                            raise QueryValidationError("Cursor anchor is no longer valid for this query")
                    page_where = where + " AND rowid <= ?"
                    page_parameters = [*parameters, ceiling]
                    if position:
                        page_where += " AND (created_at_us, message_id) < (?, ?)"
                        page_parameters.extend((position[1], position[2]))
                    rows = connection.execute(
                        f"SELECT * FROM envelopes WHERE {page_where} "
                        "ORDER BY created_at_us DESC, message_id DESC LIMIT ?",
                        (*page_parameters, limit + 1),
                    ).fetchall()
            except sqlite3.Error:
                raise MessageStorageError("Local message page could not be read") from None
        messages = tuple(self._restore_row(row) for row in rows[:limit])
        next_cursor = None
        if len(rows) > limit:
            last = messages[-1]
            next_cursor = _encode_cursor(query, ceiling, last.created_at_us, last.id)
        return MessagePage(messages, next_cursor)
