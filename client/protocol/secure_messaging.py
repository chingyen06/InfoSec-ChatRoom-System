from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric import (
    ed25519,
)

from client.crypto.encryption import (
    encrypt_message,
)

from client.crypto.signature import (
    sign_message,
)

from .constants import (
    MAX_PLAINTEXT_BYTES,
)

from .session import (
    SecureSession,
    SessionState,
)

from .envelope import (
    SecureMessageEnvelope,
)

from .aad import (
    build_aad,
)

from .signing import (
    build_signature_input,
)

from .errors import (
    ProtocolError,
    SessionStateError,
    SessionExpiredError,
    MessageEncryptionError,
    InvalidPlaintextError,
    InvalidSigningKeyError,
)


def _validate_plaintext(
    plaintext: bytes,
) -> None:

    if type(plaintext) is not bytes:
        raise InvalidPlaintextError(
            "plaintext must be bytes"
        )

    if len(plaintext) > MAX_PLAINTEXT_BYTES:
        raise InvalidPlaintextError(
            "plaintext exceeds maximum message size"
        )


def _validate_signing_key(
    private_key: ed25519.Ed25519PrivateKey,
) -> None:

    if not isinstance(
        private_key,
        ed25519.Ed25519PrivateKey,
    ):
        raise InvalidSigningKeyError(
            "invalid Ed25519 signing private key"
        )

def encrypt_secure_message(
    session: SecureSession,

    signing_private_key: (
        ed25519.Ed25519PrivateKey
    ),

    plaintext: bytes,

) -> SecureMessageEnvelope:
    """
    Encrypt and sign a message using an active session.

    Pipeline:
        Validate input
        Allocate sequence and send key
        Construct AAD
        AES-256-GCM encryption
        Ed25519 signature
        Construct secure envelope
        Recheck session state

    A reserved sequence is never reused,
    even when encryption or signing fails.
    """

    if type(session) is not SecureSession:
        raise SessionStateError(
            "invalid secure session"
        )

    _validate_plaintext(
        plaintext
    )

    _validate_signing_key(
        signing_private_key
    )

    # Session validation and sequence allocation.
    header, send_key = (
        session.allocate_outgoing()
    )

    try:

        # Construct authenticated metadata.
        aad = build_aad(
            header
        )

        # Encrypt plaintext.
        nonce, ciphertext = encrypt_message(
            send_key,

            plaintext,

            aad,
        )

        # Build deterministic signature input.
        signature_input = (
            build_signature_input(
                header,

                nonce,

                ciphertext,
            )
        )

        # Sign the encrypted message.
        signature = sign_message(
            signing_private_key,

            signature_input,
        )

        # Construct validated protocol envelope.
        envelope = SecureMessageEnvelope(
            header=header,

            nonce=nonce,

            ciphertext=ciphertext,

            signature=signature,
        )

    except ProtocolError:

        raise

    except Exception:

        raise MessageEncryptionError(
            "secure message encryption failed"
        ) from None

    finally:

        # Release this function's temporary key reference.
        del send_key

    # Reject the result if the session was closed
    # or expired during encryption.

    current_state = session.state

    if current_state == SessionState.EXPIRED:
        raise SessionExpiredError(
            "session expired during encryption"
        )

    if current_state != SessionState.ACTIVE:
        raise SessionStateError(
            "session is no longer active"
        )

    return envelope

def build_secure_send_frame(
    session: SecureSession,

    signing_private_key: (
        ed25519.Ed25519PrivateKey
    ),

    plaintext: bytes,

) -> dict[str, Any]:
    """
    Encrypt a message and construct its
    client-to-server WebSocket frame.

    This function does not perform network I/O.
    """

    envelope = encrypt_secure_message(
        session=session,

        signing_private_key=signing_private_key,

        plaintext=plaintext,
    )

    return envelope.to_send_frame()