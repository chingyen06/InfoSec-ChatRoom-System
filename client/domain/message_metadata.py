"""Derived message metadata, without rewriting the archived JSON values."""

import uuid
from datetime import datetime, timezone

_EPOCH = datetime(1970, 1, 1, tzinfo=timezone.utc)


class MessageMetadataError(ValueError):
    """Invalid metadata; diagnostics never contain the supplied value."""


def normalize_session_id(value: object) -> str | None:
    """Missing/null sessions identify legacy data, not a newly generated Session."""
    if value is None:
        return None
    try:
        if type(value) is not str:
            raise ValueError
        identifier = uuid.UUID(value)
        if identifier.version != 4 or identifier.variant != uuid.RFC_4122:
            raise ValueError
        return str(identifier)
    except ValueError:
        raise MessageMetadataError("Session identifier must be null or a UUIDv4 string") from None


def utc_microseconds(value: str) -> int:
    """Signed Unix microseconds using integer arithmetic, including pre-1970 dates."""
    try:
        if type(value) is not str:
            raise ValueError
        timestamp = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError
        delta = timestamp.astimezone(timezone.utc) - _EPOCH
        return (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    except (ValueError, OverflowError):
        raise MessageMetadataError("Message timestamp must be ISO 8601 with a representable UTC timezone") from None
