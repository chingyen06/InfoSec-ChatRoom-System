"""Transactional projections for the version 2 local schema.

Only derived columns are updated. Original timestamps, raw envelopes, extension
JSON, encrypted outbox frames and local message state remain untouched.
"""

import json
import sqlite3

from client.domain.message_metadata import normalize_session_id, utc_microseconds
from client.domain.messages import MessageEnvelope


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Outbox JSON contains duplicate fields")
        result[key] = value
    return result


def _invalid_number(value: str) -> None:
    raise ValueError("Outbox JSON contains a nonfinite number")


def outbox_session_id(frame_json: str) -> str | None:
    """Extract only explicit Session metadata from a full or legacy flat frame."""
    if type(frame_json) is not str:
        raise ValueError("Outbox frame must be JSON text")
    frame = json.loads(frame_json, object_pairs_hook=_unique_object, parse_constant=_invalid_number)
    if type(frame) is not dict:
        raise ValueError("Outbox frame must be an object")
    data = frame.get("data", frame)
    if type(data) is not dict:
        raise ValueError("Outbox frame data must be an object")
    return normalize_session_id(data.get("session_id"))


def backfill_message_metadata(connection: sqlite3.Connection) -> None:
    """Run inside migrate()'s transaction; any bad row aborts the whole upgrade."""
    for server, account, message_id, created_at, raw_json in connection.execute(
        "SELECT server_url, account_id, message_id, created_at, raw_json FROM envelopes"
    ):
        envelope = MessageEnvelope(raw_json)
        sort_key = utc_microseconds(created_at)
        if sort_key != envelope.created_at_us:
            raise ValueError("Stored timestamp and raw envelope disagree")
        connection.execute(
            "UPDATE envelopes SET session_id = ?, created_at_us = ? "
            "WHERE server_url = ? AND account_id = ? AND message_id = ?",
            (envelope.session_id, sort_key, server, account, message_id),
        )
    for server, account, local_id, created_at, frame_json in connection.execute(
        "SELECT server_url, account_id, local_id, created_at, frame_json FROM outbox"
    ):
        connection.execute(
            "UPDATE outbox SET session_id = ?, created_at_us = ? "
            "WHERE server_url = ? AND account_id = ? AND local_id = ?",
            (outbox_session_id(frame_json), utc_microseconds(created_at), server, account, local_id),
        )
