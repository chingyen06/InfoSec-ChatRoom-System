from __future__ import annotations

import hashlib
import hmac
import uuid

from collections.abc import Mapping
from dataclasses import dataclass
from threading import RLock
from typing import Any

from client.crypto.serialization import (
    encode_base64,
    decode_base64,
)

from .canonical import (
    canonical_json_bytes,
    strict_json_loads,
)

from .constants import (
    CONFIRMATION_VERSION,
    CONFIRMATION_TYPE,
    CONFIRMATION_PROOF_LENGTH,
    CONFIRMATION_KEY_LENGTH,
    TRANSCRIPT_HASH_LENGTH,
    INITIATOR_CONFIRMATION_DOMAIN,
    RESPONDER_CONFIRMATION_DOMAIN,
)

from .session import (
    SessionRole,
    SessionState,
    SecureSession,
)

from .session_keys import (
    DirectionalSessionKeys,
)

from .errors import (
    ConfirmationValidationError,
    ConfirmationAuthenticationError,
    ConfirmationIdentityError,
    ConfirmationStateError,
)


CONFIRMATION_FIELDS = frozenset({
    "version",
    "type",
    "session_id",
    "role",
    "transcript_hash",
    "proof",
})


def _validate_session_id(
    session_id: str,
) -> None:

    if type(session_id) is not str:
        raise ConfirmationValidationError(
            "session_id must be a UUID string"
        )

    try:
        parsed = uuid.UUID(session_id)

    except ValueError:
        raise ConfirmationValidationError(
            "invalid session identifier"
        ) from None

    if (
        str(parsed) != session_id

        or parsed.version != 4

        or parsed.variant != uuid.RFC_4122
    ):
        raise ConfirmationValidationError(
            "session_id must be a canonical UUIDv4"
        )


def _validate_bytes(
    value: bytes,
    length: int,
    field: str,
) -> None:

    if (
        type(value) is not bytes
        or len(value) != length
    ):
        raise ConfirmationValidationError(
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
        raise ConfirmationValidationError(
            f"invalid {field}"
        )

    try:

        decoded = decode_base64(value)

    except (TypeError, ValueError):

        raise ConfirmationValidationError(
            f"invalid {field}"
        ) from None

    _validate_bytes(
        decoded,
        length,
        field,
    )

    return decoded


def _peer_role(
    role: SessionRole,
) -> SessionRole:

    if role == SessionRole.INITIATOR:
        return SessionRole.RESPONDER

    if role == SessionRole.RESPONDER:
        return SessionRole.INITIATOR

    raise ConfirmationValidationError(
        "invalid confirmation role"
    )

@dataclass(frozen=True, slots=True, repr=False)
class ConfirmationMessage:
    """
    Structurally validated key confirmation message.

    Structural validation alone does not
    establish key possession.
    """

    session_id: str

    role: SessionRole

    transcript_hash: bytes

    proof: bytes

    version: int = CONFIRMATION_VERSION

    type: str = CONFIRMATION_TYPE

    def __post_init__(self) -> None:

        if (
            type(self.version) is not int

            or self.version != CONFIRMATION_VERSION
        ):
            raise ConfirmationValidationError(
                "unsupported confirmation version"
            )

        if (
            type(self.type) is not str

            or self.type != CONFIRMATION_TYPE
        ):
            raise ConfirmationValidationError(
                "invalid confirmation message type"
            )

        _validate_session_id(
            self.session_id
        )

        if type(self.role) is not SessionRole:
            raise ConfirmationValidationError(
                "invalid confirmation role"
            )

        _validate_bytes(
            self.transcript_hash,

            TRANSCRIPT_HASH_LENGTH,

            "transcript hash",
        )

        _validate_bytes(
            self.proof,

            CONFIRMATION_PROOF_LENGTH,

            "confirmation proof",
        )

    def to_dict(self) -> dict[str, Any]:

        return {
            "version": self.version,

            "type": self.type,

            "session_id": self.session_id,

            "role": self.role.value,

            "transcript_hash": encode_base64(
                self.transcript_hash
            ),

            "proof": encode_base64(
                self.proof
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
    ) -> ConfirmationMessage:

        if not isinstance(data, Mapping):
            raise ConfirmationValidationError(
                "confirmation must be a mapping"
            )

        if set(data.keys()) != CONFIRMATION_FIELDS:
            raise ConfirmationValidationError(
                "invalid confirmation fields"
            )

        if type(data["role"]) is not str:
            raise ConfirmationValidationError(
                "invalid confirmation role"
            )

        try:
            role = SessionRole(data["role"])

        except ValueError:
            raise ConfirmationValidationError(
                "invalid confirmation role"
            ) from None

        return cls(
            version=data["version"],

            type=data["type"],

            session_id=data["session_id"],

            role=role,

            transcript_hash=_decode_field(
                data["transcript_hash"],

                TRANSCRIPT_HASH_LENGTH,

                "transcript hash",
            ),

            proof=_decode_field(
                data["proof"],

                CONFIRMATION_PROOF_LENGTH,

                "confirmation proof",
            ),
        )

    @classmethod
    def from_json(
        cls,
        raw: str | bytes,
    ) -> ConfirmationMessage:

        return cls.from_dict(
            strict_json_loads(raw)
        )

def build_confirmation_input(
    role: SessionRole,
    transcript_hash: bytes,
) -> bytes:
    """
    Build role-specific HMAC input.

    Format:
        CONFIRMATION_DOMAIN || TRANSCRIPT_HASH
    """

    if type(role) is not SessionRole:
        raise ConfirmationValidationError(
            "invalid confirmation role"
        )

    _validate_bytes(
        transcript_hash,

        TRANSCRIPT_HASH_LENGTH,

        "transcript hash",
    )

    if role == SessionRole.INITIATOR:

        domain = INITIATOR_CONFIRMATION_DOMAIN

    else:

        domain = RESPONDER_CONFIRMATION_DOMAIN

    return domain + transcript_hash


def generate_confirmation_proof(
    confirmation_key: bytes,
    role: SessionRole,
    transcript_hash: bytes,
) -> bytes:

    _validate_bytes(
        confirmation_key,

        CONFIRMATION_KEY_LENGTH,

        "confirmation key",
    )

    message = build_confirmation_input(
        role,
        transcript_hash,
    )

    return hmac.new(
        confirmation_key,

        message,

        hashlib.sha256,
    ).digest()


def verify_confirmation_proof(
    confirmation_key: bytes,
    role: SessionRole,
    transcript_hash: bytes,
    proof: bytes,
) -> bool:

    _validate_bytes(
        proof,

        CONFIRMATION_PROOF_LENGTH,

        "confirmation proof",
    )

    expected_proof = (
        generate_confirmation_proof(
            confirmation_key,

            role,

            transcript_hash,
        )
    )

    return hmac.compare_digest(
        expected_proof,
        proof,
    )

class KeyConfirmationController:
    """
    Single-use mutual key confirmation controller.

    Initiator:
        start() -> finish(response)

    Responder:
        respond(initiation)

    Only successful confirmation activates
    the associated secure session.
    """

    def __init__(
        self,
        session: SecureSession,
        keys: DirectionalSessionKeys,
    ):

        if type(session) is not SecureSession:
            raise ConfirmationStateError(
                "invalid secure session"
            )

        if type(keys) is not DirectionalSessionKeys:
            raise ConfirmationValidationError(
                "invalid directional session keys"
            )

        if session.identity != keys.identity:
            raise ConfirmationIdentityError(
                "confirmation session identity mismatch"
            )

        if session.state != SessionState.CONFIRMING:
            raise ConfirmationStateError(
                "session must be confirming"
            )

        self._session = session

        self._identity = keys.identity

        self._transcript_hash = (
            keys.transcript_hash
        )

        self._local_confirmation_key = (
            keys.local_confirmation_key
        )

        self._peer_confirmation_key = (
            keys.peer_confirmation_key
        )

        self._started = False

        self._finished = False

        self._lock = RLock()

        self._owner = session._claim_confirmation(
            send_key=keys.send_key,
            receive_key=keys.receive_key,
        )

    @property
    def finished(self) -> bool:

        with self._lock:

            return self._finished

    def _require_confirming_unlocked(
        self,
    ) -> None:

        if self._finished:
            raise ConfirmationStateError(
                "confirmation already finished"
            )

        if (
            self._session.state
            != SessionState.CONFIRMING
        ):
            raise ConfirmationStateError(
                "session is not confirming"
            )

        if (
            self._local_confirmation_key is None

            or self._peer_confirmation_key is None
        ):
            raise ConfirmationStateError(
                "confirmation keys are unavailable"
            )

    def _clear_keys_unlocked(self) -> None:

        self._local_confirmation_key = None

        self._peer_confirmation_key = None

    def _complete_unlocked(self) -> None:

        self._session.mark_key_confirmation_complete(
            owner=self._owner
        )

        self._owner = None

        self._finished = True

        self._clear_keys_unlocked()

    def _abort_unlocked(self) -> None:

        self._finished = True

        self._owner = None

        self._clear_keys_unlocked()

        self._session.close()

    def abort(self) -> None:

        with self._lock:

            if self._finished:
                return

            self._abort_unlocked()

    def _build_local_message_unlocked(
        self,
    ) -> ConfirmationMessage:

        proof = generate_confirmation_proof(
            self._local_confirmation_key,

            self._identity.role,

            self._transcript_hash,
        )

        return ConfirmationMessage(
            session_id=self._identity.session_id,

            role=self._identity.role,

            transcript_hash=self._transcript_hash,

            proof=proof,
        )

    def _verify_peer_message_unlocked(
        self,
        message: ConfirmationMessage,
    ) -> None:

        if type(message) is not ConfirmationMessage:
            raise ConfirmationValidationError(
                "invalid confirmation message"
            )

        if (
            message.session_id
            != self._identity.session_id
        ):
            raise ConfirmationIdentityError(
                "confirmation session mismatch"
            )

        expected_role = _peer_role(
            self._identity.role
        )

        if message.role != expected_role:
            raise ConfirmationIdentityError(
                "confirmation role mismatch"
            )

        if not hmac.compare_digest(
            message.transcript_hash,

            self._transcript_hash,
        ):
            raise ConfirmationIdentityError(
                "confirmation transcript mismatch"
            )

        verified = verify_confirmation_proof(
            self._peer_confirmation_key,

            expected_role,

            self._transcript_hash,

            message.proof,
        )

        if not verified:
            raise ConfirmationAuthenticationError(
                "key confirmation proof rejected"
            )

    def start(self) -> ConfirmationMessage:
        """
        Initiator creates its confirmation proof.
        """

        with self._lock:

            if (
                self._identity.role
                != SessionRole.INITIATOR
            ):
                raise ConfirmationStateError(
                    "initiator role required"
                )

            if self._started or self._finished:
                raise ConfirmationStateError(
                    "confirmation already started or finished"
                )

            try:

                self._require_confirming_unlocked()

                message = (
                    self._build_local_message_unlocked()
                )

                self._started = True

                return message

            except Exception:

                self._abort_unlocked()

                raise

    def respond(
        self,
        initiation: ConfirmationMessage,
    ) -> ConfirmationMessage:
        """
        Responder verifies the initiator proof,
        creates its own proof and activates locally.
        """

        with self._lock:

            if (
                self._identity.role
                != SessionRole.RESPONDER
            ):
                raise ConfirmationStateError(
                    "responder role required"
                )

            if self._started or self._finished:
                raise ConfirmationStateError(
                    "confirmation already started or finished"
                )

            try:

                self._require_confirming_unlocked()

                self._verify_peer_message_unlocked(
                    initiation
                )

                response = (
                    self._build_local_message_unlocked()
                )

                self._started = True

                self._complete_unlocked()

                return response

            except Exception:

                self._abort_unlocked()

                raise

    def finish(
        self,
        response: ConfirmationMessage,
    ) -> None:
        """
        Initiator verifies the responder proof
        and activates its local session.
        """

        with self._lock:

            if (
                self._identity.role
                != SessionRole.INITIATOR
            ):
                raise ConfirmationStateError(
                    "initiator role required"
                )

            if not self._started or self._finished:
                raise ConfirmationStateError(
                    "no pending confirmation"
                )

            try:

                self._require_confirming_unlocked()

                self._verify_peer_message_unlocked(
                    response
                )

                self._complete_unlocked()

            except Exception:

                self._abort_unlocked()

                raise