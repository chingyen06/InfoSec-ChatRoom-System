"""Lossless JSON message snapshots, independent of cryptographic verification."""

from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from client.domain.context import AccountScopeError, normalize_uuid

MESSAGE_FIELDS = frozenset({
    "id", "type", "version", "sender_id", "recipient_id", "sender_device_id",
    "recipient_device_id", "ciphertext", "nonce", "sequence", "signature", "created_at",
})
MAX_SEQUENCE = 2**64 - 1


class EnvelopeValidationError(ValueError):
    """Invalid message structure; messages never contain rejected payload values."""


def _check_json(value: Any) -> None:
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError
            _check_json(item)
    elif type(value) is list:
        for item in value:
            _check_json(item)
    elif value is not None and type(value) not in (str, int, float, bool):
        raise ValueError


def json_text(value: Any) -> str:
    """Serialize JSON without coercing non-string keys or non-JSON objects."""
    try:
        _check_json(value)
        return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise EnvelopeValidationError("Message must contain only finite JSON values and string object keys") from None


def _unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _validate_message(payload: Any) -> None:
    if type(payload) is not dict or not MESSAGE_FIELDS.issubset(payload):
        raise EnvelopeValidationError("MessageOut fields are missing or invalid")
    for name in ("id", "sender_id", "recipient_id", "sender_device_id", "recipient_device_id"):
        if name.endswith("device_id") and payload[name] is None:
            continue
        try:
            normalize_uuid(payload[name])
        except ValueError:
            raise EnvelopeValidationError(f"Invalid UUID field: {name}") from None
    if type(payload["type"]) is not str or not payload["type"]:
        raise EnvelopeValidationError("Message type must be a nonempty string")
    if type(payload["version"]) is not int or not 1 <= payload["version"] <= 2**31 - 1:
        raise EnvelopeValidationError("Message version must be a positive 32-bit integer")
    if type(payload["ciphertext"]) is not str:
        raise EnvelopeValidationError("Message ciphertext must be an opaque string")
    for name in ("nonce", "signature"):
        if payload[name] is not None and type(payload[name]) is not str:
            raise EnvelopeValidationError(f"Message {name} must be a string or null")
    sequence = payload["sequence"]
    if sequence is not None and (type(sequence) is not int or not 1 <= sequence <= MAX_SEQUENCE):
        raise EnvelopeValidationError("Message sequence must be null or an integer in the unsigned 64-bit range")
    try:
        if type(payload["created_at"]) is not str:
            raise ValueError
        timestamp = datetime.fromisoformat(payload["created_at"].replace("Z", "+00:00"))
        if timestamp.tzinfo is None or timestamp.utcoffset() is None:
            raise ValueError
    except ValueError:
        raise EnvelopeValidationError("Message created_at must include an ISO 8601 timezone") from None


@dataclass(frozen=True, repr=False)
class MessageEnvelope:
    """Immutable JSON snapshot. Returned dictionaries are detached copies.

    Preserve the original JSON values, including timestamp spelling and unknown
    fields. Canonical UUIDs are exposed separately for local keys and routing.
    This structural validation does not verify signatures, tags or sender trust.
    """

    raw_json: str
    id: str = field(init=False)
    sender_id: str = field(init=False)
    recipient_id: str = field(init=False)

    def __post_init__(self) -> None:
        try:
            if type(self.raw_json) is not str:
                raise ValueError
            payload = json.loads(self.raw_json, object_pairs_hook=_unique_object)
        except (ValueError, TypeError, RecursionError):
            raise EnvelopeValidationError("Message JSON is invalid or has duplicate object keys") from None
        _validate_message(payload)
        object.__setattr__(self, "raw_json", json_text(payload))
        for name in ("id", "sender_id", "recipient_id"):
            object.__setattr__(self, name, normalize_uuid(payload[name]))

    @classmethod
    def from_message_out(cls, payload: Mapping[str, Any]) -> MessageEnvelope:
        if not isinstance(payload, Mapping):
            raise EnvelopeValidationError("MessageOut must be a JSON object")
        return cls(json_text(dict(payload)))

    def to_message_out(self) -> dict[str, Any]:
        return json.loads(self.raw_json)

    def extensions(self) -> dict[str, Any]:
        """Unknown top-level fields, without flattening a nested extensions key."""
        return {key: value for key, value in self.to_message_out().items() if key not in MESSAGE_FIELDS}

    def differing_fields(self, other: MessageEnvelope) -> tuple[str, ...]:
        """Compare every field without changing either stored snapshot.

        UUID spellings and equivalent timestamp representations are normalized
        for comparison. Unknown values retain JSON type distinctions (including
        true versus 1); report them as extensions rather than exposing arbitrary
        remote field names in conflict details.
        """
        left, right = self.to_message_out(), other.to_message_out()
        identifiers = {"id", "sender_id", "recipient_id", "sender_device_id", "recipient_device_id"}
        differences: set[str] = set()
        for name in left.keys() | right.keys():
            if name not in left or name not in right:
                different = True
            elif name in identifiers:
                first = normalize_uuid(left[name]) if left[name] is not None else None
                second = normalize_uuid(right[name]) if right[name] is not None else None
                different = first != second
            elif name == "created_at":
                first = datetime.fromisoformat(left[name].replace("Z", "+00:00"))
                second = datetime.fromisoformat(right[name].replace("Z", "+00:00"))
                different = first != second
            else:
                different = json_text(left[name]) != json_text(right[name])
            if different:
                differences.add(name if name in MESSAGE_FIELDS else "extensions")
        return tuple(sorted(differences))

    def peer_for(self, account_id: str) -> str:
        account_id = normalize_uuid(account_id)
        if self.sender_id == account_id:
            return self.recipient_id
        if self.recipient_id == account_id:
            return self.sender_id
        raise AccountScopeError("Message does not belong to the selected local account")
