from __future__ import annotations

from dataclasses import dataclass

from client.crypto.key_derivation import (
    derive_session_key,
)

from .constants import (
    SESSION_KEY_LENGTH,
    CONFIRMATION_KEY_LENGTH,
    TRANSCRIPT_HASH_LENGTH,

    INITIATOR_ENCRYPTION_KEY_INFO,
    RESPONDER_ENCRYPTION_KEY_INFO,
    INITIATOR_CONFIRMATION_KEY_INFO,
    RESPONDER_CONFIRMATION_KEY_INFO,
)

from .handshake import HandshakeResult

from .session import (
    SessionIdentity,
    SessionRole,
    SessionState,
    SecureSession,
)

from .errors import (
    KeyDerivationError,
    SessionIdentityError,
    SessionStateError,
)


def _validate_key(
    key: bytes,
    expected_length: int,
) -> None:

    if (
        type(key) is not bytes
        or len(key) != expected_length
    ):
        raise KeyDerivationError(
            "invalid derived key"
        )


def _validate_transcript_hash(
    transcript_hash: bytes,
) -> None:

    if (
        type(transcript_hash) is not bytes

        or len(transcript_hash)
        != TRANSCRIPT_HASH_LENGTH
    ):
        raise KeyDerivationError(
            "invalid transcript hash"
        )

@dataclass(frozen=True, slots=True, repr=False)
class DirectionalSessionKeys:
    """
    Derived keys for one local session identity.

    Encryption and confirmation keys are separated
    by direction and cryptographic purpose.
    """

    identity: SessionIdentity

    transcript_hash: bytes

    send_key: bytes

    receive_key: bytes

    local_confirmation_key: bytes

    peer_confirmation_key: bytes

    def __post_init__(self) -> None:

        if type(self.identity) is not SessionIdentity:
            raise KeyDerivationError(
                "invalid session identity"
            )

        _validate_transcript_hash(
            self.transcript_hash
        )

        _validate_key(
            self.send_key,
            SESSION_KEY_LENGTH,
        )

        _validate_key(
            self.receive_key,
            SESSION_KEY_LENGTH,
        )

        _validate_key(
            self.local_confirmation_key,
            CONFIRMATION_KEY_LENGTH,
        )

        _validate_key(
            self.peer_confirmation_key,
            CONFIRMATION_KEY_LENGTH,
        )

        keys = (
            self.send_key,

            self.receive_key,

            self.local_confirmation_key,

            self.peer_confirmation_key,
        )

        if len(set(keys)) != len(keys):
            raise KeyDerivationError(
                "derived keys must be distinct"
            )

    @property
    def session_id(self) -> str:

        return self.identity.session_id

    @property
    def role(self) -> SessionRole:

        return self.identity.role

def derive_directional_session_keys(
    result: HandshakeResult,
) -> DirectionalSessionKeys:
    """
    Derive four independent keys from an authenticated
    X25519 handshake result.

    HKDF-SHA256:
        IKM  = shared_secret
        Salt = transcript_hash
        Info = direction-specific domain label
    """

    if type(result) is not HandshakeResult:
        raise KeyDerivationError(
            "invalid handshake result"
        )

    if (
        type(result.shared_secret) is not bytes

        or len(result.shared_secret) != 32

        or result.shared_secret == b"\x00" * 32
    ):
        raise KeyDerivationError(
            "invalid shared secret"
        )

    _validate_transcript_hash(
        result.transcript_hash
    )

    shared_secret = result.shared_secret

    salt = result.transcript_hash

    try:

        initiator_encryption_key = (
            derive_session_key(
                shared_secret=shared_secret,

                salt=salt,

                info=INITIATOR_ENCRYPTION_KEY_INFO,
            )
        )

        responder_encryption_key = (
            derive_session_key(
                shared_secret=shared_secret,

                salt=salt,

                info=RESPONDER_ENCRYPTION_KEY_INFO,
            )
        )

        initiator_confirmation_key = (
            derive_session_key(
                shared_secret=shared_secret,

                salt=salt,

                info=INITIATOR_CONFIRMATION_KEY_INFO,
            )
        )

        responder_confirmation_key = (
            derive_session_key(
                shared_secret=shared_secret,

                salt=salt,

                info=RESPONDER_CONFIRMATION_KEY_INFO,
            )
        )

    except (TypeError, ValueError):

        raise KeyDerivationError(
            "HKDF key derivation failed"
        ) from None

    role = result.identity.role

    if role == SessionRole.INITIATOR:

        return DirectionalSessionKeys(
            identity=result.identity,

            transcript_hash=salt,

            send_key=initiator_encryption_key,

            receive_key=responder_encryption_key,

            local_confirmation_key=(
                initiator_confirmation_key
            ),

            peer_confirmation_key=(
                responder_confirmation_key
            ),
        )

    if role == SessionRole.RESPONDER:

        return DirectionalSessionKeys(
            identity=result.identity,

            transcript_hash=salt,

            send_key=responder_encryption_key,

            receive_key=initiator_encryption_key,

            local_confirmation_key=(
                responder_confirmation_key
            ),

            peer_confirmation_key=(
                initiator_confirmation_key
            ),
        )

    raise KeyDerivationError(
        "invalid session role"
    )

def install_directional_session_keys(
    session: SecureSession,
    keys: DirectionalSessionKeys,
) -> None:
    """
    Install encryption keys into a negotiating session.

    Confirmation keys remain with the handshake
    controller and must not be used for encryption.
    """

    if type(session) is not SecureSession:
        raise SessionStateError(
            "invalid secure session"
        )

    if type(keys) is not DirectionalSessionKeys:
        raise KeyDerivationError(
            "invalid directional session keys"
        )

    if session.identity != keys.identity:
        raise SessionIdentityError(
            "session identity does not match derived keys"
        )

    if session.state != SessionState.NEGOTIATING:
        raise SessionStateError(
            "session must be negotiating"
        )

    session.install_keys(
        send_key=keys.send_key,

        receive_key=keys.receive_key,
    )


def establish_session_keys(
    session: SecureSession,
    result: HandshakeResult,
) -> DirectionalSessionKeys:
    """
    Derive and install directional session keys.

    Successful installation transitions the session
    to CONFIRMING, not ACTIVE.
    """

    if type(session) is not SecureSession:
        raise SessionStateError(
            "invalid secure session"
        )

    if type(result) is not HandshakeResult:
        raise KeyDerivationError(
            "invalid handshake result"
        )

    if session.identity != result.identity:
        raise SessionIdentityError(
            "session identity does not match handshake"
        )

    if session.state != SessionState.NEGOTIATING:
        raise SessionStateError(
            "session must be negotiating"
        )

    keys = derive_directional_session_keys(
        result
    )

    install_directional_session_keys(
        session,
        keys,
    )

    return keys