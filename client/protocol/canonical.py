from __future__ import annotations

import json

from typing import Any

from .envelope import (
    AuthenticatedHeader,
    SecureMessageEnvelope,
)

from .errors import (
    CanonicalEncodingError,
    InvalidJSONError,
    DuplicateJSONKeyError,
    InvalidFieldError,
)


# Defensive limits for protocol JSON.
MAX_JSON_BYTES = 131072
MAX_JSON_DEPTH = 16

# Protocol currently uses uint64 sequence numbers.
MIN_JSON_INTEGER = -(2**63)
MAX_JSON_INTEGER = 2**64 - 1


def _validate_json_value(
    value: Any,
    depth: int = 0,
) -> None:
    """
    Validate supported protocol JSON values.

    Floating-point numbers and non-JSON Python
    objects are deliberately rejected.
    """

    if depth > MAX_JSON_DEPTH:
        raise CanonicalEncodingError(
            "maximum JSON depth exceeded"
        )

    if value is None:
        return

    if type(value) is bool:
        return

    if type(value) is str:
        try:
            value.encode("utf-8")

        except UnicodeEncodeError:
            raise CanonicalEncodingError(
                "invalid Unicode string"
            ) from None

        return

    if type(value) is int:

        if not (
            MIN_JSON_INTEGER
            <= value
            <= MAX_JSON_INTEGER
        ):
            raise CanonicalEncodingError(
                "integer outside supported range"
            )

        return

    if type(value) is list:

        for item in value:
            _validate_json_value(
                item,
                depth + 1,
            )

        return

    if type(value) is dict:

        for key, item in value.items():

            if type(key) is not str:
                raise CanonicalEncodingError(
                    "JSON object keys must be strings"
                )

            _validate_json_value(
                key,
                depth + 1,
            )

            _validate_json_value(
                item,
                depth + 1,
            )

        return

    raise CanonicalEncodingError(
        "unsupported JSON value type"
    )


def canonical_json_bytes(
    data: dict[str, Any],
) -> bytes:
    """
    Convert a JSON object into deterministic bytes.

    Rules:
    - Sorted object keys
    - No unnecessary whitespace
    - ASCII-compatible encoding
    - No floating-point numbers
    - No non-JSON Python objects
    """

    if type(data) is not dict:
        raise CanonicalEncodingError(
            "canonical JSON requires an object"
        )

    try:
        _validate_json_value(data)

        encoded = json.dumps(
            data,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")

    except (
        TypeError,
        ValueError,
        RecursionError,
        OverflowError,
    ) as exc:

        if isinstance(
            exc,
            CanonicalEncodingError,
        ):
            raise

        raise CanonicalEncodingError(
            "canonical JSON encoding failed"
        ) from None

    if len(encoded) > MAX_JSON_BYTES:
        raise CanonicalEncodingError(
            "encoded JSON exceeds maximum size"
        )

    return encoded


def _unique_object(
    pairs: list[tuple[str, Any]],
) -> dict[str, Any]:
    """
    Reject duplicate keys while parsing JSON.

    This applies to both outer and nested objects.
    """

    result: dict[str, Any] = {}

    for key, value in pairs:

        if key in result:
            raise DuplicateJSONKeyError(
                "duplicate JSON object key"
            )

        result[key] = value

    return result


def _reject_float(value: str) -> None:
    """Reject floating-point JSON values."""

    raise InvalidJSONError(
        "floating-point values are not supported"
    )


def _reject_constant(value: str) -> None:
    """Reject NaN and Infinity."""

    raise InvalidJSONError(
        "invalid JSON numeric constant"
    )


def _parse_integer(value: str) -> int:
    """Parse bounded JSON integers."""

    # Limit integer text before conversion.
    if len(value) > 20:
        raise InvalidJSONError(
            "JSON integer exceeds maximum length"
        )

    try:
        result = int(value)

    except ValueError:
        raise InvalidJSONError(
            "invalid JSON integer"
        ) from None

    if not (
        MIN_JSON_INTEGER
        <= result
        <= MAX_JSON_INTEGER
    ):
        raise InvalidJSONError(
            "JSON integer outside supported range"
        )

    return result


def strict_json_loads(
    raw: str | bytes,
) -> dict[str, Any]:
    """
    Parse an untrusted protocol JSON object.

    Reject duplicate keys, invalid UTF-8,
    floating-point values, unsupported constants,
    oversized input and excessive nesting.
    """

    if type(raw) not in (str, bytes):
        raise InvalidJSONError(
            "JSON input must be str or bytes"
        )

    # Reject clearly oversized input before encoding.
    if len(raw) > MAX_JSON_BYTES:
        raise InvalidJSONError(
            "JSON input exceeds maximum size"
        )

    try:

        if type(raw) is bytes:
            text = raw.decode("utf-8")
        else:
            text = raw

        encoded = text.encode("utf-8")

    except UnicodeError:
        raise InvalidJSONError(
            "JSON input must be valid UTF-8"
        ) from None

    if len(encoded) > MAX_JSON_BYTES:
        raise InvalidJSONError(
            "JSON input exceeds maximum size"
        )

    try:

        result = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_float=_reject_float,
            parse_constant=_reject_constant,
            parse_int=_parse_integer,
        )

    except InvalidJSONError:
        raise

    except (
        ValueError,
        TypeError,
        RecursionError,
        OverflowError,
    ):
        raise InvalidJSONError(
            "invalid JSON input"
        ) from None

    if type(result) is not dict:
        raise InvalidJSONError(
            "JSON root must be an object"
        )

    try:
        _validate_json_value(result)

    except CanonicalEncodingError:
        raise InvalidJSONError(
            "unsupported JSON structure"
        ) from None

    return result


def canonical_header_bytes(
    header: AuthenticatedHeader,
) -> bytes:
    """
    Encode the validated authenticated header.

    Used by AAD and digital signature construction.
    """

    if type(header) is not AuthenticatedHeader:
        raise InvalidFieldError(
            "header must be an AuthenticatedHeader"
        )

    return canonical_json_bytes(
        header.to_dict()
    )


def canonical_envelope_bytes(
    envelope: SecureMessageEnvelope,
) -> bytes:
    """
    Encode the complete cryptographic envelope.

    Server-generated metadata is not included.
    """

    if type(envelope) is not SecureMessageEnvelope:
        raise InvalidFieldError(
            "envelope must be a SecureMessageEnvelope"
        )

    return canonical_json_bytes(
        envelope.to_dict()
    )


def parse_envelope_json(
    raw: str | bytes,
) -> SecureMessageEnvelope:
    """
    Parse a complete cryptographic envelope.

    Structural validation only.
    """

    return SecureMessageEnvelope.from_dict(
        strict_json_loads(raw)
    )


def parse_receive_frame_json(
    raw: str | bytes,
) -> SecureMessageEnvelope:
    """
    Parse a Server-to-Client WebSocket frame.

    Duplicate JSON keys are rejected before
    envelope validation.
    """

    return SecureMessageEnvelope.from_receive_frame(
        strict_json_loads(raw)
    )