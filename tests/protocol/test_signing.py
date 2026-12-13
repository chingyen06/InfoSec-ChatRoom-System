import uuid
import os

from dataclasses import replace

import pytest

from client.crypto.key_manager import (
    generate_ed25519_keypair,
)

from client.crypto.encryption import (
    encrypt_message,
)

from client.crypto.signature import (
    sign_message,
    verify_signature,
)

from client.protocol import (
    AuthenticatedHeader,
    SecureMessageEnvelope,

    build_aad,
    build_signature_input,
    build_envelope_signature_input,

    InvalidFieldError,
)

from client.protocol.constants import (
    SIGNATURE_DOMAIN,
    AAD_LENGTH_BYTES,
    NONCE_LENGTH,
    TAG_LENGTH,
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
def nonce():

    return b"n" * NONCE_LENGTH


@pytest.fixture
def ciphertext():

    return b"c" * 32


@pytest.fixture
def signing_keys():

    return generate_ed25519_keypair()


@pytest.fixture
def signed_envelope(
    header,
    signing_keys,
):

    private_key, _ = signing_keys

    key = os.urandom(32)

    nonce, ciphertext = encrypt_message(
        key,
        b"Secure message",
        build_aad(header),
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


def flip_first_byte(value: bytes) -> bytes:

    return (
        bytes([value[0] ^ 1])
        + value[1:]
    )


# ==============================
# Signature Input Construction
# ==============================

def test_signature_input_returns_bytes(
    header,
    nonce,
    ciphertext,
):

    result = build_signature_input(
        header,
        nonce,
        ciphertext,
    )

    assert isinstance(result, bytes)


def test_signature_domain_prefix(
    header,
    nonce,
    ciphertext,
):

    result = build_signature_input(
        header,
        nonce,
        ciphertext,
    )

    assert result.startswith(
        SIGNATURE_DOMAIN
    )


def test_exact_signature_input(
    header,
    nonce,
    ciphertext,
):

    aad = build_aad(header)

    expected = (
        SIGNATURE_DOMAIN

        + len(aad).to_bytes(
            4,
            "big",
        )

        + aad
        + nonce
        + ciphertext
    )

    result = build_signature_input(
        header,
        nonce,
        ciphertext,
    )

    assert result == expected


def test_aad_length_encoding(
    header,
    nonce,
    ciphertext,
):

    result = build_signature_input(
        header,
        nonce,
        ciphertext,
    )

    start = len(SIGNATURE_DOMAIN)

    end = start + AAD_LENGTH_BYTES

    encoded_length = result[start:end]

    decoded_length = int.from_bytes(
        encoded_length,
        "big",
    )

    assert decoded_length == len(
        build_aad(header)
    )


def test_signature_input_is_deterministic(
    header,
    nonce,
    ciphertext,
):

    first = build_signature_input(
        header,
        nonce,
        ciphertext,
    )

    second = build_signature_input(
        header,
        nonce,
        ciphertext,
    )

    assert first == second


def test_envelope_signature_input_matches_sender(
    signed_envelope,
):

    sender_input = build_signature_input(
        signed_envelope.header,
        signed_envelope.nonce,
        signed_envelope.ciphertext,
    )

    receiver_input = build_envelope_signature_input(
        signed_envelope
    )

    assert sender_input == receiver_input


def test_signature_itself_is_excluded(
    signed_envelope,
):

    modified = replace(
        signed_envelope,
        signature=flip_first_byte(
            signed_envelope.signature
        ),
    )

    assert (
        build_envelope_signature_input(
            signed_envelope
        )
        ==
        build_envelope_signature_input(
            modified
        )
    )


# ==============================
# Input Validation
# ==============================

@pytest.mark.parametrize(
    "invalid_header",
    [None, {}, "header"],
)
def test_invalid_header_rejected(
    invalid_header,
    nonce,
    ciphertext,
):

    with pytest.raises(InvalidFieldError):

        build_signature_input(
            invalid_header,
            nonce,
            ciphertext,
        )


@pytest.mark.parametrize(
    "invalid_nonce",
    [
        b"",
        b"n" * 11,
        b"n" * 13,
        "nonce",
        bytearray(b"n" * 12),
    ],
)
def test_invalid_nonce_rejected(
    header,
    ciphertext,
    invalid_nonce,
):

    with pytest.raises(InvalidFieldError):

        build_signature_input(
            header,
            invalid_nonce,
            ciphertext,
        )


@pytest.mark.parametrize(
    "invalid_ciphertext",
    [
        b"",
        b"c" * 15,
        "ciphertext",
        bytearray(b"c" * 32),
    ],
)
def test_invalid_ciphertext_rejected(
    header,
    nonce,
    invalid_ciphertext,
):

    with pytest.raises(InvalidFieldError):

        build_signature_input(
            header,
            nonce,
            invalid_ciphertext,
        )


@pytest.mark.parametrize(
    "length",
    [
        TAG_LENGTH,
        MAX_CIPHERTEXT_BYTES,
    ],
)
def test_ciphertext_boundaries(
    header,
    nonce,
    length,
):

    result = build_signature_input(
        header,
        nonce,
        b"c" * length,
    )

    assert isinstance(result, bytes)


def test_oversized_ciphertext_rejected(
    header,
    nonce,
):

    with pytest.raises(InvalidFieldError):

        build_signature_input(
            header,
            nonce,
            b"c" * (
                MAX_CIPHERTEXT_BYTES + 1
            ),
        )


def test_invalid_envelope_rejected():

    with pytest.raises(InvalidFieldError):

        build_envelope_signature_input({})


# ==============================
# Ed25519 Integration
# ==============================

def test_valid_signature(
    signed_envelope,
    signing_keys,
):

    _, public_key = signing_keys

    signature_input = (
        build_envelope_signature_input(
            signed_envelope
        )
    )

    assert verify_signature(
        public_key,
        signature_input,
        signed_envelope.signature,
    )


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
def test_modified_header_signature_rejected(
    signed_envelope,
    signing_keys,
    field,
):

    _, public_key = signing_keys

    modified_header = replace(
        signed_envelope.header,
        **{field: str(uuid.uuid4())},
    )

    modified_envelope = replace(
        signed_envelope,
        header=modified_header,
    )

    assert not verify_signature(
        public_key,

        build_envelope_signature_input(
            modified_envelope
        ),

        modified_envelope.signature,
    )


def test_modified_sequence_signature_rejected(
    signed_envelope,
    signing_keys,
):

    _, public_key = signing_keys

    modified_header = replace(
        signed_envelope.header,
        sequence=2,
    )

    modified = replace(
        signed_envelope,
        header=modified_header,
    )

    assert not verify_signature(
        public_key,

        build_envelope_signature_input(
            modified
        ),

        modified.signature,
    )


def test_modified_nonce_signature_rejected(
    signed_envelope,
    signing_keys,
):

    _, public_key = signing_keys

    modified = replace(
        signed_envelope,
        nonce=flip_first_byte(
            signed_envelope.nonce
        ),
    )

    assert not verify_signature(
        public_key,

        build_envelope_signature_input(
            modified
        ),

        modified.signature,
    )


def test_modified_ciphertext_signature_rejected(
    signed_envelope,
    signing_keys,
):

    _, public_key = signing_keys

    modified = replace(
        signed_envelope,
        ciphertext=flip_first_byte(
            signed_envelope.ciphertext
        ),
    )

    assert not verify_signature(
        public_key,

        build_envelope_signature_input(
            modified
        ),

        modified.signature,
    )


def test_modified_gcm_tag_signature_rejected(
    signed_envelope,
    signing_keys,
):

    _, public_key = signing_keys

    ciphertext = signed_envelope.ciphertext

    modified_ciphertext = (
        ciphertext[:-1]
        + bytes([ciphertext[-1] ^ 1])
    )

    modified = replace(
        signed_envelope,
        ciphertext=modified_ciphertext,
    )

    assert not verify_signature(
        public_key,

        build_envelope_signature_input(
            modified
        ),

        modified.signature,
    )


def test_modified_signature_rejected(
    signed_envelope,
    signing_keys,
):

    _, public_key = signing_keys

    modified_signature = flip_first_byte(
        signed_envelope.signature
    )

    assert not verify_signature(
        public_key,

        build_envelope_signature_input(
            signed_envelope
        ),

        modified_signature,
    )


def test_wrong_public_key_rejected(
    signed_envelope,
):

    _, wrong_public_key = (
        generate_ed25519_keypair()
    )

    assert not verify_signature(
        wrong_public_key,

        build_envelope_signature_input(
            signed_envelope
        ),

        signed_envelope.signature,
    )


def test_signature_domain_separation(
    signed_envelope,
    signing_keys,
):

    _, public_key = signing_keys

    original = build_envelope_signature_input(
        signed_envelope
    )

    modified = (
        b"Different-Signature-Domain\x00"
        + original[len(SIGNATURE_DOMAIN):]
    )

    assert not verify_signature(
        public_key,
        modified,
        signed_envelope.signature,
    )


def test_signature_valid_after_serialization(
    signed_envelope,
    signing_keys,
):

    _, public_key = signing_keys

    restored = SecureMessageEnvelope.from_dict(
        signed_envelope.to_dict()
    )

    assert verify_signature(
        public_key,

        build_envelope_signature_input(
            restored
        ),

        restored.signature,
    )