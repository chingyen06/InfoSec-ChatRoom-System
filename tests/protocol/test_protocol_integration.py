import json
import os
import uuid

from dataclasses import replace

import pytest

from cryptography.exceptions import InvalidTag

from cryptography.hazmat.primitives.ciphers.aead import (
    AESGCM,
)

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
)

from client.crypto.encryption import (
    encrypt_message,
    decrypt_message,
)

from client.crypto.key_manager import (
    generate_ed25519_keypair,
)

from client.crypto.signature import (
    sign_message,
    verify_signature,
)

from client.security.replay_protection import (
    ReplayProtection,
    SequenceGenerator,
)

from client.protocol import (
    AuthenticatedHeader,
    SecureMessageEnvelope,

    canonical_header_bytes,
    canonical_envelope_bytes,

    parse_envelope_json,
    parse_receive_frame_json,

    build_aad,
    build_signature_input,
    build_envelope_signature_input,

    ProtocolError,
    InvalidFieldError,
    UnsupportedVersionError,
    UnexpectedFieldError,
    DuplicateJSONKeyError,
)

from client.protocol.constants import (
    MAX_PLAINTEXT_BYTES,
)


# ==============================
# Fixed Test Vector
# ==============================

FIXED_KEY = bytes(range(32))
FIXED_NONCE = bytes(range(12))

FIXED_PLAINTEXT = b"Phase 2 protocol test"

EXPECTED_HEADER = (
    b'{"recipient_device_id":'
    b'"00000000-0000-4000-8000-000000000005",'
    b'"recipient_id":'
    b'"00000000-0000-4000-8000-000000000004",'
    b'"sender_device_id":'
    b'"00000000-0000-4000-8000-000000000003",'
    b'"sender_id":'
    b'"00000000-0000-4000-8000-000000000002",'
    b'"sequence":1,'
    b'"session_id":'
    b'"00000000-0000-4000-8000-000000000001",'
    b'"type":"message","version":2}'
)

EXPECTED_AAD = (
    b"InfoSec-ChatRoom/v2/message/aad\x00"
    + EXPECTED_HEADER
)

EXPECTED_CIPHERTEXT = bytes.fromhex(
    "176ab768a0c5f03bfd33f8ffde8a1701"
    "a3a2e24784bbf9d2b3953c8ca3280d2d"
    "ef15becf69"
)

EXPECTED_SIGNATURE = bytes.fromhex(
    "a0e92b1858f527edb7a9d1bae69710348"
    "37d672720ba7621fc1da4335247bfae8"
    "afd4e8ea33788790fa71172d0366ac6d9"
    "729805e7b2260bc0fda1b4a3964204"
)

EXPECTED_SIGNATURE_INPUT = (
    b"InfoSec-ChatRoom/v2/message/signature\x00"
    + b"\x00\x00\x01\x5f"
    + EXPECTED_AAD
    + FIXED_NONCE
    + EXPECTED_CIPHERTEXT
)


@pytest.fixture
def fixed_header():

    return AuthenticatedHeader(
        session_id=(
            "00000000-0000-4000-8000-000000000001"
        ),
        sender_id=(
            "00000000-0000-4000-8000-000000000002"
        ),
        sender_device_id=(
            "00000000-0000-4000-8000-000000000003"
        ),
        recipient_id=(
            "00000000-0000-4000-8000-000000000004"
        ),
        recipient_device_id=(
            "00000000-0000-4000-8000-000000000005"
        ),
        sequence=1,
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
def session_key():

    return os.urandom(32)


@pytest.fixture
def signing_keys():

    return generate_ed25519_keypair()

# ==============================
# Integration Test Helpers
# ==============================

def create_signed_envelope(
    header,
    session_key,
    private_key,
    plaintext,
):
    """
    Test-only sender pipeline.

    The production implementation will be
    introduced in Phase 2-3.
    """

    aad = build_aad(header)

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
        aad,
    )

    signature_input = build_signature_input(
        header,
        nonce,
        ciphertext,
    )

    signature = sign_message(
        private_key,
        signature_input,
    )

    return SecureMessageEnvelope(
        header=header,
        nonce=nonce,
        ciphertext=ciphertext,
        signature=signature,
    )


def build_server_frame(envelope):
    """
    Simulate the proposed backend response.

    No real server or database is involved.
    """

    return {
        "v": 1,
        "type": "message",
        "data": {
            **envelope.to_dict(),

            "id": str(uuid.uuid4()),

            "created_at":
                "2026-01-01T00:00:00Z",
        },
    }


def verify_and_decrypt(
    envelope,
    session_key,
    public_key,
):
    """Test-only cryptographic verification pipeline."""

    signature_input = (
        build_envelope_signature_input(
            envelope
        )
    )

    if not verify_signature(
        public_key,
        signature_input,
        envelope.signature,
    ):
        raise ProtocolError(
            "signature verification failed"
        )

    return decrypt_message(
        session_key,
        envelope.nonce,
        envelope.ciphertext,
        build_aad(envelope.header),
    )


def receive_with_replay(
    envelope,
    session_key,
    public_key,
    replay,
    expected_header,
):
    """
    Test-only receive pipeline.

    The expected session and identity context
    must be supplied independently.
    """

    actual = envelope.header

    context_fields = (
        "type",
        "version",
        "session_id",
        "sender_id",
        "sender_device_id",
        "recipient_id",
        "recipient_device_id",
    )

    for field in context_fields:

        if (
            getattr(actual, field)
            != getattr(expected_header, field)
        ):
            raise ProtocolError(
                "session or identity mismatch"
            )

    sequence = actual.sequence

    if not replay.can_accept(sequence):

        raise ProtocolError(
            "replay rejected"
        )

    plaintext = verify_and_decrypt(
        envelope,
        session_key,
        public_key,
    )

    if not replay.accept(sequence):

        raise ProtocolError(
            "replay rejected"
        )

    return plaintext


def flip_first_byte(value):

    return (
        bytes([value[0] ^ 1])
        + value[1:]
    )


@pytest.fixture
def signed_envelope(
    header,
    session_key,
    signing_keys,
):

    private_key, _ = signing_keys

    return create_signed_envelope(
        header,
        session_key,
        private_key,
        b"Secure message",
    )

# ==============================
# Fixed Test Vector Tests
# ==============================

def test_fixed_canonical_header(
    fixed_header,
):

    assert (
        canonical_header_bytes(fixed_header)
        == EXPECTED_HEADER
    )


def test_fixed_aad(fixed_header):

    aad = build_aad(fixed_header)

    assert aad == EXPECTED_AAD

    assert len(aad) == 351


def test_fixed_ciphertext(fixed_header):

    # Direct AESGCM is used only to supply
    # a deterministic test nonce.

    ciphertext = AESGCM(FIXED_KEY).encrypt(
        FIXED_NONCE,
        FIXED_PLAINTEXT,
        build_aad(fixed_header),
    )

    assert ciphertext == EXPECTED_CIPHERTEXT


def test_fixed_signature_input(
    fixed_header,
):

    signature_input = build_signature_input(
        fixed_header,
        FIXED_NONCE,
        EXPECTED_CIPHERTEXT,
    )

    assert (
        signature_input
        == EXPECTED_SIGNATURE_INPUT
    )


def test_fixed_signature(fixed_header):

    private_key = (
        Ed25519PrivateKey.from_private_bytes(
            bytes(range(32))
        )
    )

    signature = sign_message(
        private_key,

        build_signature_input(
            fixed_header,
            FIXED_NONCE,
            EXPECTED_CIPHERTEXT,
        ),
    )

    assert signature == EXPECTED_SIGNATURE


def test_fixed_envelope_verification(
    fixed_header,
):

    private_key = (
        Ed25519PrivateKey.from_private_bytes(
            bytes(range(32))
        )
    )

    public_key = private_key.public_key()

    envelope = SecureMessageEnvelope(
        header=fixed_header,
        nonce=FIXED_NONCE,
        ciphertext=EXPECTED_CIPHERTEXT,
        signature=EXPECTED_SIGNATURE,
    )

    recovered = verify_and_decrypt(
        envelope,
        FIXED_KEY,
        public_key,
    )

    assert recovered == FIXED_PLAINTEXT

# ==============================
# Full Envelope Round-trip
# ==============================

@pytest.mark.parametrize(
    "plaintext",
    [
        b"",
        b"Hello",
        b"Secure messaging protocol",
        "繁體中文訊息".encode("utf-8"),
        bytes(range(256)),
        b"x" * MAX_PLAINTEXT_BYTES,
    ],
)
def test_full_envelope_round_trip(
    header,
    session_key,
    signing_keys,
    plaintext,
):

    private_key, public_key = signing_keys

    original = create_signed_envelope(
        header,
        session_key,
        private_key,
        plaintext,
    )

    encoded = canonical_envelope_bytes(
        original
    )

    restored = parse_envelope_json(
        encoded
    )

    assert restored == original

    recovered = verify_and_decrypt(
        restored,
        session_key,
        public_key,
    )

    assert recovered == plaintext


def test_websocket_frame_round_trip(
    signed_envelope,
    session_key,
    signing_keys,
):

    _, public_key = signing_keys

    frame = build_server_frame(
        signed_envelope
    )

    raw_json = json.dumps(frame)

    restored = parse_receive_frame_json(
        raw_json
    )

    assert restored == signed_envelope

    recovered = verify_and_decrypt(
        restored,
        session_key,
        public_key,
    )

    assert recovered == b"Secure message"


def test_send_frame_reconstruction(
    signed_envelope,
    session_key,
    signing_keys,
):

    _, public_key = signing_keys

    outgoing = signed_envelope.to_send_frame()

    reconstructed = {
        "v": outgoing["v"],
        "type": outgoing["type"],

        "data": {
            **outgoing["data"],

            "type": outgoing["type"],

            "sender_id":
                signed_envelope.header.sender_id,

            "sender_device_id":
                signed_envelope.header.sender_device_id,

            "id": str(uuid.uuid4()),

            "created_at":
                "2026-01-01T00:00:00Z",
        },
    }

    restored = parse_receive_frame_json(
        json.dumps(reconstructed)
    )

    assert restored == signed_envelope

    assert verify_and_decrypt(
        restored,
        session_key,
        public_key,
    ) == b"Secure message"

# ==============================
# Header Tampering
# ==============================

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
def test_header_tampering_rejected(
    signed_envelope,
    session_key,
    signing_keys,
    field,
):

    _, public_key = signing_keys

    modified_header = replace(
        signed_envelope.header,

        **{
            field: str(uuid.uuid4())
        },
    )

    modified = replace(
        signed_envelope,
        header=modified_header,
    )

    with pytest.raises(ProtocolError):

        verify_and_decrypt(
            modified,
            session_key,
            public_key,
        )

    with pytest.raises(InvalidTag):

        decrypt_message(
            session_key,
            modified.nonce,
            modified.ciphertext,
            build_aad(modified.header),
        )


def test_sequence_tampering_rejected(
    signed_envelope,
    session_key,
    signing_keys,
):

    _, public_key = signing_keys

    modified = replace(
        signed_envelope,

        header=replace(
            signed_envelope.header,
            sequence=2,
        ),
    )

    with pytest.raises(ProtocolError):

        verify_and_decrypt(
            modified,
            session_key,
            public_key,
        )


# ==============================
# Payload Tampering
# ==============================

@pytest.mark.parametrize(
    "field",
    [
        "nonce",
        "ciphertext",
        "signature",
    ],
)
def test_payload_tampering_rejected(
    signed_envelope,
    session_key,
    signing_keys,
    field,
):

    _, public_key = signing_keys

    original = getattr(
        signed_envelope,
        field,
    )

    modified = replace(
        signed_envelope,

        **{
            field: flip_first_byte(original)
        },
    )

    with pytest.raises(ProtocolError):

        verify_and_decrypt(
            modified,
            session_key,
            public_key,
        )


def test_wrong_session_key_rejected(
    signed_envelope,
    signing_keys,
):

    _, public_key = signing_keys

    wrong_key = os.urandom(32)

    with pytest.raises(InvalidTag):

        verify_and_decrypt(
            signed_envelope,
            wrong_key,
            public_key,
        )


def test_wrong_public_key_rejected(
    signed_envelope,
    session_key,
):

    _, wrong_public_key = (
        generate_ed25519_keypair()
    )

    with pytest.raises(ProtocolError):

        verify_and_decrypt(
            signed_envelope,
            session_key,
            wrong_public_key,
        )


def test_valid_signature_invalid_gcm_tag(
    signed_envelope,
    session_key,
    signing_keys,
):

    private_key, public_key = signing_keys

    modified_ciphertext = (
        flip_first_byte(
            signed_envelope.ciphertext
        )
    )

    new_signature = sign_message(
        private_key,

        build_signature_input(
            signed_envelope.header,
            signed_envelope.nonce,
            modified_ciphertext,
        ),
    )

    modified = replace(
        signed_envelope,
        ciphertext=modified_ciphertext,
        signature=new_signature,
    )

    assert verify_signature(
        public_key,

        build_envelope_signature_input(
            modified
        ),

        modified.signature,
    )

    with pytest.raises(InvalidTag):

        verify_and_decrypt(
            modified,
            session_key,
            public_key,
        )

# ==============================
# Protocol Downgrade
# ==============================

@pytest.mark.parametrize(
    "version",
    [
        0,
        1,
        3,
        999,
        True,
        "2",
    ],
)
def test_protocol_downgrade_rejected(
    signed_envelope,
    version,
):

    data = signed_envelope.to_dict()

    data["version"] = version

    with pytest.raises(
        UnsupportedVersionError
    ):

        parse_envelope_json(
            json.dumps(data)
        )


def test_legacy_plaintext_rejected():

    legacy = {
        "recipient_id": str(uuid.uuid4()),
        "ciphertext": "hello",
        "nonce": None,
    }

    with pytest.raises(ProtocolError):

        parse_envelope_json(
            json.dumps(legacy)
        )


def test_duplicate_protected_field_rejected(
    signed_envelope,
):

    raw = json.dumps(
        signed_envelope.to_dict()
    )

    raw = (
        raw[:-1]
        + ',"sequence":999}'
    )

    with pytest.raises(
        DuplicateJSONKeyError
    ):

        parse_envelope_json(raw)


def test_unknown_protected_field_rejected(
    signed_envelope,
):

    data = signed_envelope.to_dict()

    data["unknown_security_field"] = True

    with pytest.raises(
        UnexpectedFieldError
    ):

        parse_envelope_json(
            json.dumps(data)
        )


def test_boolean_sequence_rejected(
    signed_envelope,
):

    data = signed_envelope.to_dict()

    data["sequence"] = True

    with pytest.raises(
        InvalidFieldError
    ):

        parse_envelope_json(
            json.dumps(data)
        )


def test_frame_type_mismatch_rejected(
    signed_envelope,
):

    frame = build_server_frame(
        signed_envelope
    )

    frame["data"]["type"] = "key_exchange"

    with pytest.raises(ProtocolError):

        parse_receive_frame_json(
            json.dumps(frame)
        )


def test_server_metadata_not_signed(
    signed_envelope,
    session_key,
    signing_keys,
):

    _, public_key = signing_keys

    original_frame = build_server_frame(
        signed_envelope
    )

    modified_frame = build_server_frame(
        signed_envelope
    )

    modified_frame["data"]["created_at"] = (
        "2026-02-01T00:00:00Z"
    )

    original = parse_receive_frame_json(
        json.dumps(original_frame)
    )

    modified = parse_receive_frame_json(
        json.dumps(modified_frame)
    )

    assert original == modified

    assert verify_and_decrypt(
        modified,
        session_key,
        public_key,
    ) == b"Secure message"

# ==============================
# Replay Protection Integration
# ==============================

def test_valid_message_updates_replay_state(
    signed_envelope,
    session_key,
    signing_keys,
):

    _, public_key = signing_keys

    replay = ReplayProtection()

    assert replay.highest_sequence == 0

    recovered = receive_with_replay(
        signed_envelope,
        session_key,
        public_key,
        replay,
        signed_envelope.header,
    )

    assert recovered == b"Secure message"

    assert replay.highest_sequence == 1

    assert not replay.can_accept(1)


def test_duplicate_message_rejected(
    signed_envelope,
    session_key,
    signing_keys,
):

    _, public_key = signing_keys

    replay = ReplayProtection()

    receive_with_replay(
        signed_envelope,
        session_key,
        public_key,
        replay,
        signed_envelope.header,
    )

    with pytest.raises(
        ProtocolError,
        match="replay rejected",
    ):

        receive_with_replay(
            signed_envelope,
            session_key,
            public_key,
            replay,
            signed_envelope.header,
        )

    assert replay.highest_sequence == 1


def test_invalid_signature_does_not_update_replay(
    header,
    signed_envelope,
    session_key,
    signing_keys,
):

    _, public_key = signing_keys

    replay = ReplayProtection()

    modified = replace(
        signed_envelope,

        header=replace(
            header,
            sequence=10000,
        ),
    )

    with pytest.raises(ProtocolError):

        receive_with_replay(
            modified,
            session_key,
            public_key,
            replay,
            header,
        )

    assert replay.highest_sequence == 0

    assert replay.can_accept(1)

    recovered = receive_with_replay(
        signed_envelope,
        session_key,
        public_key,
        replay,
        header,
    )

    assert recovered == b"Secure message"

    assert replay.highest_sequence == 1


def test_invalid_gcm_tag_does_not_update_replay(
    signed_envelope,
    session_key,
    signing_keys,
):

    private_key, public_key = signing_keys

    replay = ReplayProtection()

    modified_ciphertext = (
        flip_first_byte(
            signed_envelope.ciphertext
        )
    )

    signature = sign_message(
        private_key,

        build_signature_input(
            signed_envelope.header,
            signed_envelope.nonce,
            modified_ciphertext,
        ),
    )

    modified = replace(
        signed_envelope,

        ciphertext=modified_ciphertext,

        signature=signature,
    )

    with pytest.raises(InvalidTag):

        receive_with_replay(
            modified,
            session_key,
            public_key,
            replay,
            signed_envelope.header,
        )

    assert replay.highest_sequence == 0

    assert replay.can_accept(1)

    assert receive_with_replay(
        signed_envelope,
        session_key,
        public_key,
        replay,
        signed_envelope.header,
    ) == b"Secure message"


def test_out_of_order_messages_accepted(
    header,
    session_key,
    signing_keys,
):

    private_key, public_key = signing_keys

    replay = ReplayProtection()

    messages = {}

    for sequence in (1, 2, 3):

        current_header = replace(
            header,
            sequence=sequence,
        )

        messages[sequence] = (
            create_signed_envelope(
                current_header,
                session_key,
                private_key,
                str(sequence).encode(),
            )
        )

    for sequence in (3, 1, 2):

        recovered = receive_with_replay(
            messages[sequence],
            session_key,
            public_key,
            replay,
            header,
        )

        assert recovered == (
            str(sequence).encode()
        )

    assert replay.highest_sequence == 3

    for sequence in (1, 2, 3):

        assert not replay.can_accept(sequence)


def test_old_message_outside_window_rejected(
    header,
    session_key,
    signing_keys,
):

    private_key, public_key = signing_keys

    replay = ReplayProtection(
        window_size=64
    )

    latest = create_signed_envelope(
        replace(header, sequence=100),
        session_key,
        private_key,
        b"Latest",
    )

    old = create_signed_envelope(
        replace(header, sequence=36),
        session_key,
        private_key,
        b"Old",
    )

    receive_with_replay(
        latest,
        session_key,
        public_key,
        replay,
        header,
    )

    with pytest.raises(
        ProtocolError,
        match="replay rejected",
    ):

        receive_with_replay(
            old,
            session_key,
            public_key,
            replay,
            header,
        )

    assert replay.highest_sequence == 100

# ==============================
# Cross-session Isolation
# ==============================

def test_independent_session_sequences():

    session_a = SequenceGenerator()
    session_b = SequenceGenerator()

    assert session_a.next_sequence() == 1

    assert session_a.next_sequence() == 2

    assert session_b.next_sequence() == 1


def test_independent_session_replay_windows():

    replay_a = ReplayProtection()
    replay_b = ReplayProtection()

    assert replay_a.accept(1)

    assert not replay_a.can_accept(1)

    assert replay_b.can_accept(1)

    assert replay_b.accept(1)


def test_cross_session_replay_rejected(
    signed_envelope,
    session_key,
    signing_keys,
):

    _, public_key = signing_keys

    new_session_header = replace(
        signed_envelope.header,

        session_id=str(uuid.uuid4()),
    )

    replay = ReplayProtection()

    with pytest.raises(
        ProtocolError,
        match="session or identity mismatch",
    ):

        receive_with_replay(
            signed_envelope,
            session_key,
            public_key,
            replay,
            new_session_header,
        )

    assert replay.highest_sequence == 0


def test_cross_session_id_tampering_rejected(
    signed_envelope,
    session_key,
    signing_keys,
):

    _, public_key = signing_keys

    new_session_header = replace(
        signed_envelope.header,

        session_id=str(uuid.uuid4()),
    )

    modified = replace(
        signed_envelope,

        header=new_session_header,
    )

    replay = ReplayProtection()

    with pytest.raises(
        ProtocolError,
        match="signature verification failed",
    ):

        receive_with_replay(
            modified,
            session_key,
            public_key,
            replay,
            new_session_header,
        )

    assert replay.highest_sequence == 0


def test_new_session_can_start_at_one(
    header,
    signing_keys,
):

    private_key, public_key = signing_keys

    key_a = os.urandom(32)
    key_b = os.urandom(32)

    header_a = header

    header_b = replace(
        header,

        session_id=str(uuid.uuid4()),
        sequence=1,
    )

    message_a = create_signed_envelope(
        header_a,
        key_a,
        private_key,
        b"Session A",
    )

    message_b = create_signed_envelope(
        header_b,
        key_b,
        private_key,
        b"Session B",
    )

    replay_a = ReplayProtection()
    replay_b = ReplayProtection()

    assert receive_with_replay(
        message_a,
        key_a,
        public_key,
        replay_a,
        header_a,
    ) == b"Session A"

    assert receive_with_replay(
        message_b,
        key_b,
        public_key,
        replay_b,
        header_b,
    ) == b"Session B"

    assert replay_a.highest_sequence == 1
    assert replay_b.highest_sequence == 1