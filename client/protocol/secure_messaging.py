from __future__ import annotations

from typing import Any

from cryptography.hazmat.primitives.asymmetric import (
    ed25519,
)

from client.crypto.encryption import (
    encrypt_message,
    decrypt_message,
)

from client.crypto.signature import (
    sign_message,
    verify_signature,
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
    build_envelope_signature_input,
)

from .canonical import (
    parse_receive_frame_json,
)

from cryptography.exceptions import InvalidTag

from .errors import (
    ProtocolError,
    InvalidFieldError,

    SessionStateError,
    SessionExpiredError,

    MessageEncryptionError,
    InvalidPlaintextError,
    InvalidSigningKeyError,

    MessageDecryptionError,
    MessageAuthenticationError,
    InvalidVerificationKeyError,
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

def _validate_secure_envelope(
    envelope: SecureMessageEnvelope,
) -> None:

    if type(envelope) is not SecureMessageEnvelope:
        raise InvalidFieldError(
            "invalid secure message envelope"
        )


def _validate_verification_key(
    public_key: ed25519.Ed25519PublicKey,
) -> None:

    if not isinstance(
        public_key,
        ed25519.Ed25519PublicKey,
    ):
        raise InvalidVerificationKeyError(
            "invalid Ed25519 verification public key"
        )

def decrypt_secure_message(
    session: SecureSession,

    trusted_signing_public_key: (
        ed25519.Ed25519PublicKey
    ),

    envelope: SecureMessageEnvelope,

) -> bytes:
    """
    Authenticate and decrypt a message using
    an active secure session.

    Pipeline:
        Validate input
        Validate session and incoming identity
        Replay pre-check
        Verify Ed25519 signature
        Reconstruct AAD
        AES-GCM authenticated decryption
        Commit replay state
        Return verified plaintext

    Plaintext is never returned unless every
    validation step succeeds.
    """

    if type(session) is not SecureSession:
        raise SessionStateError(
            "invalid secure session"
        )

    _validate_secure_envelope(
        envelope
    )

    _validate_verification_key(
        trusted_signing_public_key
    )

    # Validate session state, peer identity,
    # sequence limit and replay eligibility.
    #
    # This does NOT update replay state.

    receive_key = session.prepare_incoming(
        envelope.header
    )

    try:

        # Reconstruct the authenticated
        # signature input.

        signature_input = (
            build_envelope_signature_input(
                envelope
            )
        )

        # Verify the trusted sender's signature
        # before attempting AES-GCM decryption.

        verified = verify_signature(
            trusted_signing_public_key,

            signature_input,

            envelope.signature,
        )

        if not verified:
            raise MessageAuthenticationError(
                "secure message authentication failed"
            )

        # Reconstruct authenticated metadata.

        aad = build_aad(
            envelope.header
        )

        # AES-GCM authenticated decryption.
        # Raises InvalidTag on authentication failure.

        plaintext = decrypt_message(
            receive_key,

            envelope.nonce,

            envelope.ciphertext,

            aad,
        )

    except InvalidTag:

        raise MessageAuthenticationError(
            "secure message authentication failed"
        ) from None

    except ProtocolError:

        raise

    except Exception:

        raise MessageDecryptionError(
            "secure message decryption failed"
        ) from None

    finally:

        # Release the temporary receive key reference.
        del receive_key

    # Commit only after successful signature
    # verification and authenticated decryption.
    #
    # This rechecks session state and rejects
    # concurrent duplicate acceptance.

    session.commit_incoming(
        envelope.header
    )

    return plaintext

def decrypt_secure_receive_frame(
    session: SecureSession,

    trusted_signing_public_key: (
        ed25519.Ed25519PublicKey
    ),

    raw_frame: str | bytes,

) -> bytes:
    """
    Parse and decrypt a server-to-client
    secure WebSocket message frame.

    This function does not perform network I/O.
    """

    envelope = parse_receive_frame_json(
        raw_frame
    )

    return decrypt_secure_message(
        session=session,

        trusted_signing_public_key=(
            trusted_signing_public_key
        ),

        envelope=envelope,
    )

