import uuid

from dataclasses import (
    FrozenInstanceError,
    replace,
)

import pytest

from client.protocol import (
    AuthenticatedHeader,
    SecureMessageEnvelope,

    InvalidFieldError,
    InvalidMessageTypeError,
    UnsupportedVersionError,
    MissingFieldError,
    UnexpectedFieldError,
)

from client.protocol.constants import (
    FRAME_VERSION,
    MESSAGE_VERSION,
    MAX_SEQUENCE_NUMBER,
    MAX_CIPHERTEXT_BYTES,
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
# Authenticated Header Tests
# ==============================

def test_valid_header(header):

    assert header.version == MESSAGE_VERSION
    assert header.type == "message"
    assert header.sequence == 1


def test_header_round_trip(header):

    restored = AuthenticatedHeader.from_dict(
        header.to_dict()
    )

    assert restored == header


def test_header_is_immutable(header):

    with pytest.raises(FrozenInstanceError):
        header.sequence = 2


@pytest.mark.parametrize(
    "field",
    [
        "session_id",
        "sender_id",
        "sender_device_id",
        "recipient_id",
        "recipient_device_id",
    ],
)
def test_invalid_uuid_rejected(header, field):

    with pytest.raises(InvalidFieldError):

        replace(
            header,
            **{field: "invalid-uuid"},
        )


def test_noncanonical_uuid_rejected(header):

    with pytest.raises(InvalidFieldError):

        replace(
            header,
            sender_id=header.sender_id.replace("-", ""),
        )


def test_non_v4_session_id_rejected(header):

    with pytest.raises(InvalidFieldError):

        replace(
            header,
            session_id=str(uuid.uuid1()),
        )


@pytest.mark.parametrize(
    "sequence",
    [
        0,
        -1,
        MAX_SEQUENCE_NUMBER + 1,
        True,
        False,
        1.0,
        "1",
        None,
    ],
)
def test_invalid_sequence_rejected(
    header,
    sequence,
):

    with pytest.raises(InvalidFieldError):

        replace(
            header,
            sequence=sequence,
        )


@pytest.mark.parametrize(
    "sequence",
    [1, MAX_SEQUENCE_NUMBER],
)
def test_sequence_boundaries(header, sequence):

    updated = replace(
        header,
        sequence=sequence,
    )

    assert updated.sequence == sequence


@pytest.mark.parametrize(
    "version",
    [1, 3, 2.0, "2", True, None],
)
def test_invalid_version_rejected(
    header,
    version,
):

    with pytest.raises(UnsupportedVersionError):

        replace(
            header,
            version=version,
        )


@pytest.mark.parametrize(
    "message_type",
    ["key_exchange", "unknown", "", None],
)
def test_invalid_message_type_rejected(
    header,
    message_type,
):

    with pytest.raises(InvalidMessageTypeError):

        replace(
            header,
            type=message_type,
        )


def test_missing_header_field_rejected(header):

    data = header.to_dict()

    del data["session_id"]

    with pytest.raises(MissingFieldError):

        AuthenticatedHeader.from_dict(data)


def test_unknown_header_field_rejected(header):

    data = header.to_dict()

    data["unknown"] = "value"

    with pytest.raises(UnexpectedFieldError):

        AuthenticatedHeader.from_dict(data)


# ==============================
# Secure Envelope Tests
# ==============================

def test_valid_envelope(envelope):

    assert len(envelope.nonce) == 12
    assert len(envelope.signature) == 64
    assert len(envelope.ciphertext) == 32


def test_envelope_round_trip(envelope):

    restored = SecureMessageEnvelope.from_dict(
        envelope.to_dict()
    )

    assert restored == envelope


def test_envelope_is_immutable(envelope):

    with pytest.raises(FrozenInstanceError):
        envelope.nonce = b"x" * 12


@pytest.mark.parametrize(
    "nonce",
    [b"", b"x" * 11, b"x" * 13, "invalid"],
)
def test_invalid_nonce_rejected(
    envelope,
    nonce,
):

    with pytest.raises(InvalidFieldError):

        replace(
            envelope,
            nonce=nonce,
        )


@pytest.mark.parametrize(
    "signature",
    [b"", b"x" * 63, b"x" * 65, "invalid"],
)
def test_invalid_signature_rejected(
    envelope,
    signature,
):

    with pytest.raises(InvalidFieldError):

        replace(
            envelope,
            signature=signature,
        )


@pytest.mark.parametrize(
    "ciphertext",
    [b"", b"x" * 15, "invalid"],
)
def test_invalid_ciphertext_rejected(
    envelope,
    ciphertext,
):

    with pytest.raises(InvalidFieldError):

        replace(
            envelope,
            ciphertext=ciphertext,
        )


def test_maximum_ciphertext_accepted(envelope):

    updated = replace(
        envelope,
        ciphertext=b"x" * MAX_CIPHERTEXT_BYTES,
    )

    restored = SecureMessageEnvelope.from_dict(
        updated.to_dict()
    )

    assert restored == updated


def test_oversized_ciphertext_rejected(envelope):

    with pytest.raises(InvalidFieldError):

        replace(
            envelope,
            ciphertext=(
                b"x" * (MAX_CIPHERTEXT_BYTES + 1)
            ),
        )


@pytest.mark.parametrize(
    "field",
    ["nonce", "ciphertext", "signature"],
)
def test_invalid_base64_rejected(
    envelope,
    field,
):

    data = envelope.to_dict()

    data[field] = "invalid base64!"

    with pytest.raises(InvalidFieldError):

        SecureMessageEnvelope.from_dict(data)


def test_noncanonical_base64_rejected(envelope):

    data = envelope.to_dict()

    # Canonical Base64 for 16 zero bytes ends in AA==.
    # AB== decodes to the same final byte but has
    # non-zero padding bits.

    data["ciphertext"] = "A" * 21 + "B=="

    with pytest.raises(InvalidFieldError):

        SecureMessageEnvelope.from_dict(data)


def test_missing_payload_field_rejected(envelope):

    data = envelope.to_dict()

    del data["signature"]

    with pytest.raises(MissingFieldError):

        SecureMessageEnvelope.from_dict(data)


def test_unknown_payload_field_rejected(envelope):

    data = envelope.to_dict()

    data["unknown"] = "value"

    with pytest.raises(UnexpectedFieldError):

        SecureMessageEnvelope.from_dict(data)


# ==============================
# Transport Frame Tests
# ==============================

def test_send_frame(envelope):

    frame = envelope.to_send_frame()

    assert frame["v"] == FRAME_VERSION
    assert frame["type"] == "message"

    data = frame["data"]

    assert data["version"] == MESSAGE_VERSION
    assert data["sequence"] == 1

    assert (
        data["session_id"]
        == envelope.header.session_id
    )

    assert "sender_id" not in data
    assert "sender_device_id" not in data
    assert "type" not in data


def test_parse_message_out(envelope):

    data = envelope.to_dict()

    data["id"] = str(uuid.uuid4())
    data["created_at"] = "2026-01-01T00:00:00Z"

    restored = (
        SecureMessageEnvelope.from_message_out(data)
    )

    assert restored == envelope


def test_parse_receive_frame(envelope):

    frame = {
        "v": FRAME_VERSION,
        "type": "message",
        "data": {
            **envelope.to_dict(),

            "id": str(uuid.uuid4()),
            "created_at": "2026-01-01T00:00:00Z",
        },
    }

    restored = (
        SecureMessageEnvelope.from_receive_frame(frame)
    )

    assert restored == envelope


@pytest.mark.parametrize(
    "version",
    [0, 2, True, "1", 1.0],
)
def test_invalid_frame_version_rejected(
    envelope,
    version,
):

    frame = {
        "v": version,
        "type": "message",
        "data": envelope.to_dict(),
    }

    with pytest.raises(UnsupportedVersionError):

        SecureMessageEnvelope.from_receive_frame(
            frame
        )


def test_invalid_frame_type_rejected(envelope):

    frame = {
        "v": FRAME_VERSION,
        "type": "key_exchange",
        "data": envelope.to_dict(),
    }

    with pytest.raises(InvalidMessageTypeError):

        SecureMessageEnvelope.from_receive_frame(
            frame
        )