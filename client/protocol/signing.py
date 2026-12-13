from __future__ import annotations

from .constants import (
    SIGNATURE_DOMAIN,
    AAD_LENGTH_BYTES,
    NONCE_LENGTH,
    TAG_LENGTH,
    MAX_CIPHERTEXT_BYTES,
)

from .envelope import (
    AuthenticatedHeader,
    SecureMessageEnvelope,
)

from .aad import build_aad

from .errors import InvalidFieldError


def build_signature_input(
    header: AuthenticatedHeader,
    nonce: bytes,
    ciphertext: bytes,
) -> bytes:
    """
    Construct deterministic Ed25519 signing input.

    Format:
        SIGNATURE_DOMAIN
        || AAD_LENGTH (4-byte unsigned big-endian)
        || AAD
        || NONCE
        || CIPHERTEXT_WITH_TAG

    This function does not generate or verify
    digital signatures.
    """

    if type(header) is not AuthenticatedHeader:
        raise InvalidFieldError(
            "header must be an AuthenticatedHeader"
        )

    if type(nonce) is not bytes:
        raise InvalidFieldError(
            "nonce must be bytes"
        )

    if len(nonce) != NONCE_LENGTH:
        raise InvalidFieldError(
            "nonce has invalid length"
        )

    if type(ciphertext) is not bytes:
        raise InvalidFieldError(
            "ciphertext must be bytes"
        )

    if len(ciphertext) < TAG_LENGTH:
        raise InvalidFieldError(
            "ciphertext is too short"
        )

    if len(ciphertext) > MAX_CIPHERTEXT_BYTES:
        raise InvalidFieldError(
            "ciphertext is too long"
        )

    aad = build_aad(header)

    aad_length = len(aad).to_bytes(
        AAD_LENGTH_BYTES,
        byteorder="big",
        signed=False,
    )

    return (
        SIGNATURE_DOMAIN
        + aad_length
        + aad
        + nonce
        + ciphertext
    )


def build_envelope_signature_input(
    envelope: SecureMessageEnvelope,
) -> bytes:
    """
    Reconstruct signing input from a received
    secure message envelope.

    The signature itself and server-generated
    metadata are excluded.
    """

    if type(envelope) is not SecureMessageEnvelope:
        raise InvalidFieldError(
            "envelope must be a SecureMessageEnvelope"
        )

    return build_signature_input(
        header=envelope.header,
        nonce=envelope.nonce,
        ciphertext=envelope.ciphertext,
    )