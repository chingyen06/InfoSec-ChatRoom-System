import json
import uuid

import pytest

from client.protocol import (
    AuthenticatedHeader,
    SecureMessageEnvelope,

    canonical_json_bytes,
    strict_json_loads,
    canonical_header_bytes,
    canonical_envelope_bytes,
    parse_envelope_json,
    parse_receive_frame_json,

    CanonicalEncodingError,
    InvalidJSONError,
    DuplicateJSONKeyError,
    InvalidFieldError,
)

from client.protocol.canonical import (
    MAX_JSON_BYTES,
    MAX_JSON_DEPTH,
)


@pytest.fixture
def header():

    return AuthenticatedHeader(
        session_id=str(uuid.uuid4()),

        sender_id=str(uuid.uuid4()),
        sender_device_id=str(uuid.uuid4()),

        recipient_id=str(uuid.uuid4()),
        recipient_device_id=str(uuid.uuid4()),

        sequence=1,
    )


@pytest.fixture
def envelope(header):

    return SecureMessageEnvelope(
        header=header,
        nonce=b"n" * 12,
        ciphertext=b"c" * 32,
        signature=b"s" * 64,
    )


# ==============================
# Canonical JSON Encoding
# ==============================

def test_deterministic_key_order():

    first = {
        "version": 2,
        "sequence": 1,
    }

    second = {
        "sequence": 1,
        "version": 2,
    }

    assert (
        canonical_json_bytes(first)
        == canonical_json_bytes(second)
    )


def test_exact_canonical_encoding():

    data = {
        "version": 2,
        "sequence": 1,
    }

    assert canonical_json_bytes(data) == (
        b'{"sequence":1,"version":2}'
    )


def test_nested_key_order():

    first = {
        "z": 1,
        "data": {
            "b": 2,
            "a": 1,
        },
    }

    second = {
        "data": {
            "a": 1,
            "b": 2,
        },
        "z": 1,
    }

    assert (
        canonical_json_bytes(first)
        == canonical_json_bytes(second)
    )


def test_unicode_encoding():

    data = {"text": "\u6e2c\u8a66"}

    encoded = canonical_json_bytes(data)

    assert encoded == (
        b'{"text":"\\u6e2c\\u8a66"}'
    )

    assert strict_json_loads(encoded) == data


def test_valid_json_types():

    data = {
        "integer": 1,
        "boolean": True,
        "null": None,
        "array": [1, False, "text"],
        "object": {"value": 2},
    }

    encoded = canonical_json_bytes(data)

    assert strict_json_loads(encoded) == data


@pytest.mark.parametrize(
    "value",
    [
        1.0,
        1.5,
        float("nan"),
        float("inf"),
        b"bytes",
        bytearray(b"bytes"),
        (1, 2),
        {1, 2},
        uuid.UUID(int=1),
        2**64,
        -(2**63) - 1,
    ],
)
def test_unsupported_values_rejected(value):

    with pytest.raises(CanonicalEncodingError):

        canonical_json_bytes({
            "value": value,
        })


def test_non_string_key_rejected():

    with pytest.raises(CanonicalEncodingError):

        canonical_json_bytes({
            1: "invalid",
        })


def test_invalid_unicode_rejected():

    with pytest.raises(CanonicalEncodingError):

        canonical_json_bytes({
            "value": "\ud800",
        })


@pytest.mark.parametrize(
    "value",
    [
        [],
        "string",
        1,
        None,
    ],
)
def test_non_object_root_encoding_rejected(value):

    with pytest.raises(CanonicalEncodingError):

        canonical_json_bytes(value)


def test_oversized_encoding_rejected():

    with pytest.raises(CanonicalEncodingError):

        canonical_json_bytes({
            "value": "x" * MAX_JSON_BYTES,
        })


def test_excessive_encoding_depth_rejected():

    data = {"value": 1}

    for _ in range(MAX_JSON_DEPTH + 1):

        data = {
            "nested": data,
        }

    with pytest.raises(CanonicalEncodingError):

        canonical_json_bytes(data)


# ==============================
# Strict JSON Parsing
# ==============================

def test_valid_json_parsing():

    assert strict_json_loads(
        '{"sequence":1,"version":2}'
    ) == {
        "sequence": 1,
        "version": 2,
    }


def test_valid_utf8_bytes():

    assert strict_json_loads(
        b'{"sequence":1}'
    ) == {
        "sequence": 1,
    }


def test_noncanonical_whitespace_accepted():

    data = strict_json_loads(
        '{ "version": 2, "sequence": 1 }'
    )

    assert canonical_json_bytes(data) == (
        b'{"sequence":1,"version":2}'
    )


def test_duplicate_key_rejected():

    with pytest.raises(DuplicateJSONKeyError):

        strict_json_loads(
            '{"sequence":1,"sequence":2}'
        )


def test_nested_duplicate_key_rejected():

    with pytest.raises(DuplicateJSONKeyError):

        strict_json_loads(
            '{"data":{"sequence":1,"sequence":2}}'
        )


def test_escaped_duplicate_key_rejected():

    with pytest.raises(DuplicateJSONKeyError):

        strict_json_loads(
            r'{"sequence":1,"\u0073equence":2}'
        )


@pytest.mark.parametrize(
    "raw",
    [
        "",
        "not json",
        '{"value":}',
        '{"value":1,}',
        '{"value":1} trailing',
        "[]",
        "null",
        "true",
        "123",
        '"string"',
    ],
)
def test_invalid_json_rejected(raw):

    with pytest.raises(InvalidJSONError):

        strict_json_loads(raw)


@pytest.mark.parametrize(
    "raw",
    [
        '{"value":1.0}',
        '{"value":1.5}',
        '{"value":1e5}',
        '{"value":NaN}',
        '{"value":Infinity}',
        '{"value":-Infinity}',
    ],
)
def test_invalid_numeric_values_rejected(raw):

    with pytest.raises(InvalidJSONError):

        strict_json_loads(raw)


def test_uint64_maximum_accepted():

    data = strict_json_loads(
        '{"sequence":18446744073709551615}'
    )

    assert data["sequence"] == 2**64 - 1


@pytest.mark.parametrize(
    "raw",
    [
        '{"value":18446744073709551616}',
        '{"value":-9223372036854775809}',
        '{"value":999999999999999999999999}',
    ],
)
def test_out_of_range_integer_rejected(raw):

    with pytest.raises(InvalidJSONError):

        strict_json_loads(raw)


def test_invalid_utf8_rejected():

    with pytest.raises(InvalidJSONError):

        strict_json_loads(
            b'{"value":"\xff"}'
        )


def test_unpaired_surrogate_rejected():

    with pytest.raises(InvalidJSONError):

        strict_json_loads(
            r'{"value":"\ud800"}'
        )


def test_oversized_json_rejected():

    raw = (
        '{"value":"'
        + "x" * MAX_JSON_BYTES
        + '"}'
    )

    with pytest.raises(InvalidJSONError):

        strict_json_loads(raw)


def test_excessive_parsing_depth_rejected():

    raw = (
        '{"nested":' * (MAX_JSON_DEPTH + 1)
        + "1"
        + "}" * (MAX_JSON_DEPTH + 1)
    )

    with pytest.raises(InvalidJSONError):

        strict_json_loads(raw)


# ==============================
# Authenticated Header Encoding
# ==============================

def test_canonical_header_encoding(header):

    encoded = canonical_header_bytes(header)

    assert isinstance(encoded, bytes)

    assert strict_json_loads(encoded) == (
        header.to_dict()
    )


def test_header_key_order_independent(header):

    original = header.to_dict()

    reversed_fields = dict(
        reversed(list(original.items()))
    )

    restored = AuthenticatedHeader.from_dict(
        reversed_fields
    )

    assert (
        canonical_header_bytes(header)
        == canonical_header_bytes(restored)
    )


def test_invalid_header_object_rejected():

    with pytest.raises(InvalidFieldError):

        canonical_header_bytes({})


# ==============================
# Secure Envelope Integration
# ==============================

def test_canonical_envelope_encoding(envelope):

    encoded = canonical_envelope_bytes(
        envelope
    )

    assert isinstance(encoded, bytes)

    assert strict_json_loads(encoded) == (
        envelope.to_dict()
    )


def test_envelope_json_round_trip(envelope):

    encoded = canonical_envelope_bytes(
        envelope
    )

    restored = parse_envelope_json(encoded)

    assert restored == envelope


def test_invalid_envelope_object_rejected():

    with pytest.raises(InvalidFieldError):

        canonical_envelope_bytes({})


def test_receive_frame_json(envelope):

    frame = {
        "v": 1,
        "type": "message",

        "data": {
            **envelope.to_dict(),

            "id": str(uuid.uuid4()),

            "created_at":
                "2026-01-01T00:00:00Z",
        },
    }

    raw = json.dumps(frame)

    restored = parse_receive_frame_json(raw)

    assert restored == envelope


def test_duplicate_frame_field_rejected(envelope):

    data = json.dumps(
        envelope.to_dict()
    )

    raw = (
        '{"v":1,"v":1,'
        '"type":"message",'
        '"data":'
        + data
        + "}"
    )

    with pytest.raises(DuplicateJSONKeyError):

        parse_receive_frame_json(raw)


def test_duplicate_envelope_field_rejected(envelope):

    raw = json.dumps(
        envelope.to_dict()
    )

    raw = (
        raw[:-1]
        + ',"sequence":2}'
    )

    with pytest.raises(DuplicateJSONKeyError):

        parse_envelope_json(raw)


def test_invalid_sequence_type_rejected(envelope):

    data = envelope.to_dict()

    data["sequence"] = True

    raw = canonical_json_bytes(data)

    with pytest.raises(InvalidFieldError):

        parse_envelope_json(raw)