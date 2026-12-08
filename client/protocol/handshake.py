from __future__ import annotations

import hashlib

from dataclasses import dataclass, replace
from threading import RLock
from collections.abc import Mapping
from typing import Any

from cryptography.hazmat.primitives.asymmetric import (
    x25519,
    ed25519,
)

from client.crypto.key_manager import (
    generate_x25519_keypair,
    serialize_public_key,
    deserialize_x25519_public_key,
)

from client.crypto.key_exchange import (
    exchange_shared_secret,
)

from client.crypto.serialization import (
    encode_base64,
    decode_base64,
)

from client.crypto.signature import (
    sign_message,
    verify_signature,
)

from .canonical import (
    canonical_json_bytes,
    strict_json_loads,
)

from .session import (
    SessionIdentity,
    SessionRole,
    SessionState,
    SecureSession,
    SessionRegistry,
)

from .constants import (
    HANDSHAKE_VERSION,
    HANDSHAKE_INIT,
    HANDSHAKE_RESPONSE,
    HANDSHAKE_INIT_DOMAIN,
    HANDSHAKE_RESPONSE_DOMAIN,
    HANDSHAKE_TRANSCRIPT_DOMAIN,
    HANDSHAKE_LENGTH_BYTES,
    X25519_PUBLIC_KEY_LENGTH,
    TRANSCRIPT_HASH_LENGTH,
    SIGNATURE_LENGTH,
)

from .errors import (
    ProtocolError,
    HandshakeValidationError,
    HandshakeAuthenticationError,
    HandshakeIdentityError,
    HandshakeStateError,
    KeyAgreementError,
)


HANDSHAKE_FIELDS = frozenset({
    "version",
    "type",
    "session_id",
    "initiator_user_id",
    "initiator_device_id",
    "responder_user_id",
    "responder_device_id",
    "ephemeral_public_key",
    "init_hash",
    "signature",
})


def _sha256(data: bytes) -> bytes:

    return hashlib.sha256(data).digest()


def _validate_bytes(
    value: bytes,
    length: int,
    field: str,
) -> None:

    if (
        type(value) is not bytes
        or len(value) != length
    ):
        raise HandshakeValidationError(
            f"invalid {field}"
        )


def _decode_field(
    value: str,
    length: int,
    field: str,
) -> bytes:

    expected_chars = 4 * ((length + 2) // 3)

    if (
        type(value) is not str
        or len(value) != expected_chars
    ):
        raise HandshakeValidationError(
            f"invalid {field}"
        )

    try:
        decoded = decode_base64(value)

    except (TypeError, ValueError):
        raise HandshakeValidationError(
            f"invalid {field}"
        ) from None

    _validate_bytes(
        decoded,
        length,
        field,
    )

    return decoded

@dataclass(frozen=True, slots=True, repr=False)
class HandshakeMessage:
    """
    Structurally validated handshake message.

    Structural validity does not imply
    cryptographic authentication.
    """

    session_id: str

    initiator_user_id: str
    initiator_device_id: str

    responder_user_id: str
    responder_device_id: str

    type: str

    ephemeral_public_key: bytes

    init_hash: bytes | None

    signature: bytes

    version: int = HANDSHAKE_VERSION

    def __post_init__(self) -> None:

        if (
            type(self.version) is not int
            or self.version != HANDSHAKE_VERSION
        ):
            raise HandshakeValidationError(
                "unsupported handshake version"
            )

        if (
            type(self.type) is not str
            or self.type not in (
                HANDSHAKE_INIT,
                HANDSHAKE_RESPONSE,
            )
        ):
            raise HandshakeValidationError(
                "invalid handshake type"
            )

        # Reuse SessionIdentity validation.
        try:

            SessionIdentity(
                session_id=self.session_id,

                local_user_id=(
                    self.initiator_user_id
                ),
                local_device_id=(
                    self.initiator_device_id
                ),

                peer_user_id=(
                    self.responder_user_id
                ),
                peer_device_id=(
                    self.responder_device_id
                ),

                role=SessionRole.INITIATOR,
            )

        except ProtocolError:
            raise HandshakeValidationError(
                "invalid handshake identity"
            ) from None

        _validate_bytes(
            self.ephemeral_public_key,
            X25519_PUBLIC_KEY_LENGTH,
            "ephemeral public key",
        )

        _validate_bytes(
            self.signature,
            SIGNATURE_LENGTH,
            "signature",
        )

        if self.type == HANDSHAKE_INIT:

            if self.init_hash is not None:
                raise HandshakeValidationError(
                    "init must not contain an init hash"
                )

        else:

            _validate_bytes(
                self.init_hash,
                TRANSCRIPT_HASH_LENGTH,
                "init hash",
            )

    def unsigned_dict(self) -> dict[str, Any]:

        return {
            "version": self.version,

            "type": self.type,

            "session_id": self.session_id,

            "initiator_user_id":
                self.initiator_user_id,

            "initiator_device_id":
                self.initiator_device_id,

            "responder_user_id":
                self.responder_user_id,

            "responder_device_id":
                self.responder_device_id,

            "ephemeral_public_key":
                encode_base64(
                    self.ephemeral_public_key
                ),

            "init_hash": (
                None
                if self.init_hash is None
                else encode_base64(
                    self.init_hash
                )
            ),
        }

    def to_dict(self) -> dict[str, Any]:

        return {
            **self.unsigned_dict(),

            "signature": encode_base64(
                self.signature
            ),
        }

    def to_bytes(self) -> bytes:

        return canonical_json_bytes(
            self.to_dict()
        )

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
    ) -> HandshakeMessage:

        if not isinstance(data, Mapping):
            raise HandshakeValidationError(
                "handshake must be a mapping"
            )

        if set(data.keys()) != HANDSHAKE_FIELDS:
            raise HandshakeValidationError(
                "invalid handshake fields"
            )

        values = dict(data)

        values["ephemeral_public_key"] = (
            _decode_field(
                data["ephemeral_public_key"],
                X25519_PUBLIC_KEY_LENGTH,
                "ephemeral public key",
            )
        )

        values["signature"] = _decode_field(
            data["signature"],
            SIGNATURE_LENGTH,
            "signature",
        )

        if data["init_hash"] is not None:

            values["init_hash"] = _decode_field(
                data["init_hash"],
                TRANSCRIPT_HASH_LENGTH,
                "init hash",
            )

        return cls(**values)

    @classmethod
    def from_json(
        cls,
        raw: str | bytes,
    ) -> HandshakeMessage:

        return cls.from_dict(
            strict_json_loads(raw)
        )

@dataclass(frozen=True, slots=True, repr=False)
class HandshakeResult:
    """
    Intermediate authenticated key agreement result.

    Not an AES session key.
    """

    identity: SessionIdentity

    shared_secret: bytes

    transcript_hash: bytes

    def __post_init__(self) -> None:

        if type(self.identity) is not SessionIdentity:
            raise HandshakeValidationError(
                "invalid session identity"
            )

        _validate_bytes(
            self.shared_secret,
            32,
            "shared secret",
        )

        if self.shared_secret == b"\x00" * 32:
            raise KeyAgreementError(
                "invalid shared secret"
            )

        _validate_bytes(
            self.transcript_hash,
            TRANSCRIPT_HASH_LENGTH,
            "transcript hash",
        )

def build_handshake_signature_input(
    message: HandshakeMessage,
) -> bytes:

    if type(message) is not HandshakeMessage:
        raise HandshakeValidationError(
            "invalid handshake message"
        )

    domain = (
        HANDSHAKE_INIT_DOMAIN

        if message.type == HANDSHAKE_INIT

        else HANDSHAKE_RESPONSE_DOMAIN
    )

    return (
        domain
        + canonical_json_bytes(
            message.unsigned_dict()
        )
    )


def sign_handshake_message(
    message: HandshakeMessage,
    private_key: ed25519.Ed25519PrivateKey,
) -> HandshakeMessage:

    signature = sign_message(
        private_key,

        build_handshake_signature_input(
            message
        ),
    )

    return replace(
        message,
        signature=signature,
    )


def verify_handshake_message(
    message: HandshakeMessage,
    trusted_public_key: ed25519.Ed25519PublicKey,
) -> None:

    if not verify_signature(
        trusted_public_key,

        build_handshake_signature_input(
            message
        ),

        message.signature,
    ):
        raise HandshakeAuthenticationError(
            "handshake signature verification failed"
        )


def validate_handshake_identity(
    message: HandshakeMessage,
    identity: SessionIdentity,
) -> None:

    if identity.role == SessionRole.INITIATOR:

        expected = (
            identity.session_id,

            identity.local_user_id,
            identity.local_device_id,

            identity.peer_user_id,
            identity.peer_device_id,
        )

    else:

        expected = (
            identity.session_id,

            identity.peer_user_id,
            identity.peer_device_id,

            identity.local_user_id,
            identity.local_device_id,
        )

    actual = (
        message.session_id,

        message.initiator_user_id,
        message.initiator_device_id,

        message.responder_user_id,
        message.responder_device_id,
    )

    if actual != expected:
        raise HandshakeIdentityError(
            "handshake identity mismatch"
        )


def compute_transcript_hash(
    initiation: HandshakeMessage,
    response: HandshakeMessage,
) -> bytes:

    if (
        initiation.type != HANDSHAKE_INIT

        or response.type != HANDSHAKE_RESPONSE
    ):
        raise HandshakeValidationError(
            "invalid transcript message types"
        )

    identity_fields = (
        "session_id",
        "initiator_user_id",
        "initiator_device_id",
        "responder_user_id",
        "responder_device_id",
        "version",
    )

    if any(
        getattr(initiation, field)
        != getattr(response, field)

        for field in identity_fields
    ):
        raise HandshakeIdentityError(
            "transcript identity mismatch"
        )

    init_bytes = initiation.to_bytes()

    response_bytes = response.to_bytes()

    if response.init_hash != _sha256(init_bytes):
        raise HandshakeIdentityError(
            "response does not match initiation"
        )

    transcript = (
        HANDSHAKE_TRANSCRIPT_DOMAIN

        + len(init_bytes).to_bytes(
            HANDSHAKE_LENGTH_BYTES,
            "big",
        )

        + init_bytes

        + len(response_bytes).to_bytes(
            HANDSHAKE_LENGTH_BYTES,
            "big",
        )

        + response_bytes
    )

    return _sha256(transcript)


def _establish_shared_secret(
    private_key: x25519.X25519PrivateKey,
    peer_public_key: bytes,
) -> bytes:

    try:

        public_key = (
            deserialize_x25519_public_key(
                peer_public_key
            )
        )

        shared_secret = exchange_shared_secret(
            private_key,
            public_key,
        )

    except (TypeError, ValueError):
        raise KeyAgreementError(
            "X25519 key agreement failed"
        ) from None

    if (
        type(shared_secret) is not bytes

        or len(shared_secret) != 32

        or shared_secret == b"\x00" * 32
    ):
        raise KeyAgreementError(
            "invalid shared secret"
        )

    return shared_secret

class InitiatorHandshake:
    """
    Single-use initiator handshake controller.
    """

    def __init__(
        self,
        session: SecureSession,
        registry: SessionRegistry,
        signing_private_key: (
            ed25519.Ed25519PrivateKey
        ),
        trusted_peer_signing_key: (
            ed25519.Ed25519PublicKey
        ),
    ):

        if (
            session.identity.role
            != SessionRole.INITIATOR
        ):
            raise HandshakeStateError(
                "initiator role required"
            )

        if not isinstance(
            signing_private_key,
            ed25519.Ed25519PrivateKey,
        ):
            raise HandshakeValidationError(
                "invalid local signing key"
            )

        if not isinstance(
            trusted_peer_signing_key,
            ed25519.Ed25519PublicKey,
        ):
            raise HandshakeValidationError(
                "invalid trusted peer key"
            )

        self._session = session

        self._registry = registry

        self._signing_private_key = (
            signing_private_key
        )

        self._trusted_peer_signing_key = (
            trusted_peer_signing_key
        )

        self._ephemeral_private_key = None

        self._initiation = None

        self._finished = False

        self._lock = RLock()

    def start(self) -> HandshakeMessage:

        with self._lock:

            if (
                self._finished

                or self._initiation is not None

                or self._session.state
                != SessionState.PENDING
            ):
                raise HandshakeStateError(
                    "handshake cannot be started"
                )

            # Reserve the session ID before use.
            self._registry.register(
                self._session
            )

            try:

                self._session.begin_negotiation()

                private_key, public_key = (
                    generate_x25519_keypair()
                )

                identity = self._session.identity

                unsigned = HandshakeMessage(
                    session_id=identity.session_id,

                    initiator_user_id=(
                        identity.local_user_id
                    ),

                    initiator_device_id=(
                        identity.local_device_id
                    ),

                    responder_user_id=(
                        identity.peer_user_id
                    ),

                    responder_device_id=(
                        identity.peer_device_id
                    ),

                    type=HANDSHAKE_INIT,

                    ephemeral_public_key=(
                        serialize_public_key(
                            public_key
                        )
                    ),

                    init_hash=None,

                    signature=b"\x00" * 64,
                )

                initiation = (
                    sign_handshake_message(
                        unsigned,

                        self._signing_private_key,
                    )
                )

                self._ephemeral_private_key = (
                    private_key
                )

                self._initiation = initiation

                return initiation

            except Exception:

                self.abort()

                raise

    def finish(
        self,
        response: HandshakeMessage,
    ) -> HandshakeResult:

        with self._lock:

            if (
                self._finished

                or self._initiation is None

                or self._ephemeral_private_key
                is None
            ):
                raise HandshakeStateError(
                    "no pending initiation"
                )

            try:

                if (
                    self._session.state
                    != SessionState.NEGOTIATING
                ):
                    raise HandshakeStateError(
                        "session is not negotiating"
                    )

                if (
                    type(response)
                    is not HandshakeMessage

                    or response.type
                    != HANDSHAKE_RESPONSE
                ):
                    raise HandshakeValidationError(
                        "expected handshake response"
                    )

                validate_handshake_identity(
                    response,

                    self._session.identity,
                )

                verify_handshake_message(
                    response,

                    self._trusted_peer_signing_key,
                )

                transcript_hash = (
                    compute_transcript_hash(
                        self._initiation,
                        response,
                    )
                )

                shared_secret = (
                    _establish_shared_secret(
                        self._ephemeral_private_key,

                        response.ephemeral_public_key,
                    )
                )

                if (
                    self._session.state
                    != SessionState.NEGOTIATING
                ):
                    raise HandshakeStateError(
                        "session is no longer negotiating"
                    )

                result = HandshakeResult(
                    identity=self._session.identity,

                    shared_secret=shared_secret,

                    transcript_hash=transcript_hash,
                )

            except Exception:

                self.abort()

                raise

            self._finished = True

            self._ephemeral_private_key = None

            self._signing_private_key = None

            return result

    def abort(self) -> None:

        with self._lock:

            self._finished = True

            self._ephemeral_private_key = None

            self._signing_private_key = None

            self._session.close()

def respond_to_handshake(
    initiation: HandshakeMessage,

    session: SecureSession,

    registry: SessionRegistry,

    signing_private_key: (
        ed25519.Ed25519PrivateKey
    ),

    trusted_peer_signing_key: (
        ed25519.Ed25519PublicKey
    ),

) -> tuple[HandshakeMessage, HandshakeResult]:

    if (
        session.identity.role
        != SessionRole.RESPONDER
    ):
        raise HandshakeStateError(
            "responder role required"
        )

    if session.state != SessionState.PENDING:
        raise HandshakeStateError(
            "responder session must be pending"
        )

    if (
        type(initiation) is not HandshakeMessage

        or initiation.type != HANDSHAKE_INIT
    ):
        raise HandshakeValidationError(
            "expected handshake initiation"
        )

    validate_handshake_identity(
        initiation,
        session.identity,
    )

    # Authenticate before allocating registered
    # session state or ephemeral key material.

    verify_handshake_message(
        initiation,

        trusted_peer_signing_key,
    )

    # Reject duplicate session identifiers.
    registry.register(session)

    try:

        session.begin_negotiation()

        private_key, public_key = (
            generate_x25519_keypair()
        )

        unsigned = HandshakeMessage(
            session_id=initiation.session_id,

            initiator_user_id=(
                initiation.initiator_user_id
            ),

            initiator_device_id=(
                initiation.initiator_device_id
            ),

            responder_user_id=(
                initiation.responder_user_id
            ),

            responder_device_id=(
                initiation.responder_device_id
            ),

            type=HANDSHAKE_RESPONSE,

            ephemeral_public_key=(
                serialize_public_key(
                    public_key
                )
            ),

            init_hash=_sha256(
                initiation.to_bytes()
            ),

            signature=b"\x00" * 64,
        )

        response = sign_handshake_message(
            unsigned,
            signing_private_key,
        )

        shared_secret = (
            _establish_shared_secret(
                private_key,

                initiation.ephemeral_public_key,
            )
        )

        transcript_hash = (
            compute_transcript_hash(
                initiation,
                response,
            )
        )

        if session.state != SessionState.NEGOTIATING:
            raise HandshakeStateError(
                "session is no longer negotiating"
            )

        result = HandshakeResult(
            identity=session.identity,

            shared_secret=shared_secret,

            transcript_hash=transcript_hash,
        )

        return response, result

    except Exception:

        session.close()

        raise

    finally:

        private_key = None