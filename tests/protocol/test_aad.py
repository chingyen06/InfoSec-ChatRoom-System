import uuid
import os

from dataclasses import replace

import pytest

from cryptography.exceptions import InvalidTag

from client.crypto.encryption import (
    encrypt_message,
    decrypt_message,
)

from client.protocol import (
    AuthenticatedHeader,
    canonical_header_bytes,
    build_aad,
    InvalidFieldError,
)

from client.protocol.constants import (
    AAD_DOMAIN,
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


# ==============================
# AAD Construction
# ==============================

def test_aad_returns_bytes(header):

    aad = build_aad(header)

    assert isinstance(aad, bytes)


def test_aad_domain_prefix(header):

    aad = build_aad(header)

    assert aad.startswith(AAD_DOMAIN)


def test_exact_aad_construction(header):

    expected = (
        AAD_DOMAIN
        + canonical_header_bytes(header)
    )

    assert build_aad(header) == expected


def test_aad_is_deterministic(header):

    assert (
        build_aad(header)
        == build_aad(header)
    )


def test_equivalent_headers_produce_same_aad(header):

    data = header.to_dict()

    reordered = dict(
        reversed(list(data.items()))
    )

    restored = AuthenticatedHeader.from_dict(
        reordered
    )

    assert (
        build_aad(header)
        == build_aad(restored)
    )


@pytest.mark.parametrize(
    "invalid_header",
    [None, {}, "header", 1],
)
def test_invalid_header_rejected(invalid_header):

    with pytest.raises(InvalidFieldError):

        build_aad(invalid_header)


# ==============================
# Authenticated Header Changes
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
def test_identity_change_changes_aad(
    header,
    field,
):

    modified = replace(
        header,
        **{field: str(uuid.uuid4())},
    )

    assert (
        build_aad(header)
        != build_aad(modified)
    )


def test_sequence_change_changes_aad(header):

    modified = replace(
        header,
        sequence=2,
    )

    assert (
        build_aad(header)
        != build_aad(modified)
    )


# ==============================
# AES-GCM Integration
# ==============================

def test_encryption_with_aad(header):

    key = os.urandom(32)

    plaintext = b"Secure message"

    aad = build_aad(header)

    nonce, ciphertext = encrypt_message(
        key,
        plaintext,
        aad,
    )

    recovered = decrypt_message(
        key,
        nonce,
        ciphertext,
        aad,
    )

    assert recovered == plaintext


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
def test_modified_identity_rejected_by_aesgcm(
    header,
    field,
):

    key = os.urandom(32)

    nonce, ciphertext = encrypt_message(
        key,
        b"Secure message",
        build_aad(header),
    )

    modified = replace(
        header,
        **{field: str(uuid.uuid4())},
    )

    with pytest.raises(InvalidTag):

        decrypt_message(
            key,
            nonce,
            ciphertext,
            build_aad(modified),
        )


def test_modified_sequence_rejected_by_aesgcm(
    header,
):

    key = os.urandom(32)

    nonce, ciphertext = encrypt_message(
        key,
        b"Secure message",
        build_aad(header),
    )

    modified = replace(
        header,
        sequence=2,
    )

    with pytest.raises(InvalidTag):

        decrypt_message(
            key,
            nonce,
            ciphertext,
            build_aad(modified),
        )


def test_missing_aad_rejected(header):

    key = os.urandom(32)

    nonce, ciphertext = encrypt_message(
        key,
        b"Secure message",
        build_aad(header),
    )

    with pytest.raises(InvalidTag):

        decrypt_message(
            key,
            nonce,
            ciphertext,
            b"",
        )


def test_modified_aad_domain_rejected(header):

    key = os.urandom(32)

    aad = build_aad(header)

    nonce, ciphertext = encrypt_message(
        key,
        b"Secure message",
        aad,
    )

    modified_aad = (
        b"Different-Domain\x00"
        + canonical_header_bytes(header)
    )

    with pytest.raises(InvalidTag):

        decrypt_message(
            key,
            nonce,
            ciphertext,
            modified_aad,
        )