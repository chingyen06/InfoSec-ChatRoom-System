from __future__ import annotations

import time
import uuid
import hmac

from dataclasses import dataclass
from enum import Enum
from threading import RLock

from client.security.replay_protection import (
    ReplayProtection,
    SequenceGenerator,
)

from .constants import (
    SESSION_KEY_LENGTH,
    DEFAULT_SESSION_LIFETIME_SECONDS,
    MAX_MESSAGES_PER_DIRECTION,
)

from .envelope import AuthenticatedHeader

from .errors import (
    SessionStateError,
    SessionExpiredError,
    SessionIdentityError,
    SessionKeyError,
    SessionLimitError,
    SessionNotFoundError,
    DuplicateSessionError,
    ReplayRejectedError,
)


class SessionRole(str, Enum):

    INITIATOR = "initiator"
    RESPONDER = "responder"


class SessionState(str, Enum):

    PENDING = "pending"
    NEGOTIATING = "negotiating"
    CONFIRMING = "confirming"
    ACTIVE = "active"
    CLOSED = "closed"
    EXPIRED = "expired"


TERMINAL_STATES = frozenset({
    SessionState.CLOSED,
    SessionState.EXPIRED,
})

def _validate_uuid(
    value: str,
    field_name: str,
    *,
    require_v4: bool = False,
) -> None:

    if type(value) is not str:
        raise SessionIdentityError(
            f"{field_name} must be a UUID string"
        )

    try:
        parsed = uuid.UUID(value)

    except ValueError:
        raise SessionIdentityError(
            f"{field_name} must be a valid UUID"
        ) from None

    if str(parsed) != value:
        raise SessionIdentityError(
            f"{field_name} must use canonical UUID format"
        )

    if require_v4 and (
        parsed.version != 4
        or parsed.variant != uuid.RFC_4122
    ):
        raise SessionIdentityError(
            f"{field_name} must be a UUIDv4"
        )


@dataclass(frozen=True, slots=True, repr=False)
class SessionIdentity:

    session_id: str

    local_user_id: str
    local_device_id: str

    peer_user_id: str
    peer_device_id: str

    role: SessionRole

    def __post_init__(self) -> None:

        _validate_uuid(
            self.session_id,
            "session_id",
            require_v4=True,
        )

        _validate_uuid(
            self.local_user_id,
            "local_user_id",
        )

        _validate_uuid(
            self.local_device_id,
            "local_device_id",
        )

        _validate_uuid(
            self.peer_user_id,
            "peer_user_id",
        )

        _validate_uuid(
            self.peer_device_id,
            "peer_device_id",
        )

        if type(self.role) is not SessionRole:
            raise SessionIdentityError(
                "invalid session role"
            )

        if self.local_device_id == self.peer_device_id:
            raise SessionIdentityError(
                "local and peer devices must differ"
            )

    @classmethod
    def create_initiator(
        cls,
        *,
        local_user_id: str,
        local_device_id: str,
        peer_user_id: str,
        peer_device_id: str,
    ) -> SessionIdentity:

        return cls(
            session_id=str(uuid.uuid4()),

            local_user_id=local_user_id,
            local_device_id=local_device_id,

            peer_user_id=peer_user_id,
            peer_device_id=peer_device_id,

            role=SessionRole.INITIATOR,
        )

    def outgoing_header(
        self,
        sequence: int,
    ) -> AuthenticatedHeader:

        return AuthenticatedHeader(
            session_id=self.session_id,

            sender_id=self.local_user_id,
            sender_device_id=self.local_device_id,

            recipient_id=self.peer_user_id,
            recipient_device_id=self.peer_device_id,

            sequence=sequence,
        )

    def validate_incoming_header(
        self,
        header: AuthenticatedHeader,
    ) -> None:

        if type(header) is not AuthenticatedHeader:
            raise SessionIdentityError(
                "invalid authenticated header"
            )

        if (
            header.session_id != self.session_id
            or header.sender_id != self.peer_user_id
            or header.sender_device_id != self.peer_device_id
            or header.recipient_id != self.local_user_id
            or header.recipient_device_id != self.local_device_id
        ):
            raise SessionIdentityError(
                "session or device identity mismatch"
            )

class SecureSession:
    """
    In-memory session state and directional key storage.

    This class does not perform authenticated key
    exchange or cryptographic key confirmation.
    """

    def __init__(
        self,
        identity: SessionIdentity,
        *,
        lifetime_seconds: int = (
            DEFAULT_SESSION_LIFETIME_SECONDS
        ),
        max_messages: int = (
            MAX_MESSAGES_PER_DIRECTION
        ),
        replay_window_size: int = 64,
    ):

        if type(identity) is not SessionIdentity:
            raise SessionIdentityError(
                "invalid session identity"
            )

        if (
            type(lifetime_seconds) is not int
            or not 1 <= lifetime_seconds <= 2**31 - 1
        ):
            raise SessionStateError(
                "invalid session lifetime"
            )

        if (
            type(max_messages) is not int
            or not 1 <= max_messages
            <= MAX_MESSAGES_PER_DIRECTION
        ):
            raise SessionLimitError(
                "invalid session message limit"
            )

        self._identity = identity

        self._state = SessionState.PENDING

        self._created_at = time.monotonic()

        self._expires_at = (
            self._created_at + lifetime_seconds
        )

        self._max_messages = max_messages

        self._send_key: bytes | None = None
        self._receive_key: bytes | None = None
        self._peer_signing_key = None

        self._confirmation_owner: object | None = None

        self._sequence = SequenceGenerator()

        self._replay = ReplayProtection(
            window_size=replay_window_size
        )

        self._sent_count = 0

        self._lock = RLock()

    @property
    def identity(self) -> SessionIdentity:

        return self._identity

    @property
    def session_id(self) -> str:

        return self._identity.session_id

    @property
    def state(self) -> SessionState:

        with self._lock:

            self._check_expiration_unlocked()

            return self._state

    @property
    def sent_count(self) -> int:

        with self._lock:

            return self._sent_count

    @property
    def highest_received_sequence(self) -> int:

        with self._lock:

            return self._replay.highest_sequence

    def _clear_keys_unlocked(self) -> None:

        self._send_key = None

        self._receive_key = None

        self._peer_signing_key = None

        self._confirmation_owner = None

    def _check_expiration_unlocked(self) -> None:

        if self._state in TERMINAL_STATES:
            return

        if time.monotonic() >= self._expires_at:

            self._clear_keys_unlocked()

            self._state = SessionState.EXPIRED

    def _require_state_unlocked(
        self,
        required: SessionState,
    ) -> None:

        self._check_expiration_unlocked()

        if self._state == SessionState.EXPIRED:
            raise SessionExpiredError(
                "session has expired"
            )

        if self._state != required:
            raise SessionStateError(
                "invalid session state"
            )

    def begin_negotiation(self) -> None:

        with self._lock:

            self._require_state_unlocked(
                SessionState.PENDING
            )

            self._state = (
                SessionState.NEGOTIATING
            )

    def close(self) -> None:

        with self._lock:

            self._check_expiration_unlocked()

            if self._state in TERMINAL_STATES:
                return

            self._clear_keys_unlocked()

            self._state = SessionState.CLOSED

    def install_keys(
        self,
        *,
        send_key: bytes,
        receive_key: bytes,
    ) -> None:

        with self._lock:

            self._require_state_unlocked(
                SessionState.NEGOTIATING
            )

            for key in (
                send_key,
                receive_key,
            ):

                if (
                    type(key) is not bytes
                    or len(key) != SESSION_KEY_LENGTH
                ):
                    raise SessionKeyError(
                        "invalid directional session key"
                    )

            if send_key == receive_key:
                raise SessionKeyError(
                    "directional keys must differ"
                )

            self._send_key = send_key

            self._receive_key = receive_key

            self._state = (
                SessionState.CONFIRMING
            )

    def mark_key_confirmation_complete(
        self,
        *,
        owner: object | None = None,
    ) -> None:
        """
        Activate a session through its assigned
        confirmation controller.

        The controller must verify the peer proof
        before calling this method.
        """

        with self._lock:

            self._require_state_unlocked(
                SessionState.CONFIRMING
            )

            if (
                owner is None
                or self._confirmation_owner is None
                or owner is not self._confirmation_owner
            ):
                raise SessionStateError(
                    "confirmation ownership required"
                )

            if (
                self._send_key is None
                or self._receive_key is None
            ):
                raise SessionKeyError(
                    "session keys are unavailable"
                )

            self._confirmation_owner = None

            self._state = SessionState.ACTIVE

    def validate_confirmation_keys(
        self,
        *,
        send_key: bytes,
        receive_key: bytes,
    ) -> None:
        """
        Ensure the confirmation controller is bound
        to the encryption keys installed in this session.
        """

        with self._lock:

            self._require_state_unlocked(
                SessionState.CONFIRMING
            )

            if (
                self._send_key is None
                or self._receive_key is None
            ):
                raise SessionKeyError(
                    "session keys are unavailable"
                )

            if (
                type(send_key) is not bytes
                or type(receive_key) is not bytes
            ):
                raise SessionKeyError(
                    "invalid confirmation key context"
                )

            send_matches = hmac.compare_digest(
                self._send_key,
                send_key,
            )

            receive_matches = hmac.compare_digest(
                self._receive_key,
                receive_key,
            )

            if not (send_matches and receive_matches):
                raise SessionKeyError(
                    "installed session keys do not match"
                )

    def _claim_confirmation(
        self,
        *,
        send_key: bytes,
        receive_key: bytes,
    ) -> object:
        """
        Reserve confirmation ownership for exactly
        one controller.

        Internal protocol interface only.
        """

        with self._lock:

            self._require_state_unlocked(
                SessionState.CONFIRMING
            )

            if self._confirmation_owner is not None:
                raise SessionStateError(
                    "confirmation controller already assigned"
                )

            self.validate_confirmation_keys(
                send_key=send_key,
                receive_key=receive_key,
            )

            owner = object()

            self._confirmation_owner = owner

            return owner

    def allocate_outgoing(
        self,
    ) -> tuple[AuthenticatedHeader, bytes]:
        """
        Reserve an outgoing sequence number.

        A reserved sequence is never reused,
        even if encryption or transmission fails.
        """

        with self._lock:

            self._require_state_unlocked(
                SessionState.ACTIVE
            )

            if self._send_key is None:
                raise SessionKeyError(
                    "send key is unavailable"
                )

            if (
                self._sent_count
                >= self._max_messages
            ):
                raise SessionLimitError(
                    "session send limit reached"
                )

            sequence = (
                self._sequence.next_sequence()
            )

            header = (
                self._identity.outgoing_header(
                    sequence
                )
            )

            self._sent_count += 1

            return header, self._send_key

    def _validate_incoming_unlocked(
        self,
        header: AuthenticatedHeader,
    ) -> None:

        self._require_state_unlocked(
            SessionState.ACTIVE
        )

        self._identity.validate_incoming_header(
            header
        )

        if (
            header.sequence
            > self._max_messages
        ):
            raise SessionLimitError(
                "session receive limit exceeded"
            )

    def prepare_incoming(
        self,
        header: AuthenticatedHeader,
    ) -> bytes:
        """
        Validate incoming context and pre-check replay.

        Does not update replay state.
        """

        with self._lock:

            self._validate_incoming_unlocked(
                header
            )

            if self._receive_key is None:
                raise SessionKeyError(
                    "receive key is unavailable"
                )

            if not self._replay.can_accept(
                header.sequence
            ):
                raise ReplayRejectedError(
                    "message replay rejected"
                )

            return self._receive_key

    def commit_incoming(
        self,
        header: AuthenticatedHeader,
    ) -> None:
        """
        Commit replay state ONLY after successful
        signature and AEAD verification.

        The caller is responsible for cryptographic
        verification before calling this method.
        """

        with self._lock:

            self._validate_incoming_unlocked(
                header
            )

            if not self._replay.accept(
                header.sequence
            ):
                raise ReplayRejectedError(
                    "message replay rejected"
                )

class SessionRegistry:
    """
    Manage sessions for one local account/device
    in a single server context.

    Session identifiers are not reused during
    the lifetime of this registry.
    """

    MAX_SESSIONS = 256
    MAX_USED_IDS = 65536

    def __init__(
        self,
        *,
        local_user_id: str,
        local_device_id: str,
    ):

        _validate_uuid(
            local_user_id,
            "local_user_id",
        )

        _validate_uuid(
            local_device_id,
            "local_device_id",
        )

        self._local_user_id = local_user_id

        self._local_device_id = local_device_id

        self._sessions: dict[
            str, SecureSession
        ] = {}

        self._used_ids: set[str] = set()
        self._closed = False

        self._lock = RLock()

    def register(
        self,
        session: SecureSession,
    ) -> None:

        if type(session) is not SecureSession:
            raise SessionIdentityError(
                "invalid secure session"
            )

        with self._lock:

            if self._closed:
                raise SessionStateError("session registry is closed")

            identity = session.identity

            if (
                identity.local_user_id
                != self._local_user_id

                or identity.local_device_id
                != self._local_device_id
            ):
                raise SessionIdentityError(
                    "session belongs to another local context"
                )

            if (
                session.session_id
                in self._used_ids
            ):
                raise DuplicateSessionError(
                    "session identifier already used"
                )

            if session.state != SessionState.PENDING:
                raise SessionStateError(
                    "only pending sessions may be registered"
                )

            # Never evict a live session or forget a used ID to admit a new one.
            if len(self._used_ids) >= self.MAX_USED_IDS:
                raise SessionLimitError("session ID budget exhausted; renew adapter")
            if len(self._sessions) >= self.MAX_SESSIONS:
                self.cleanup_inactive()
                if len(self._sessions) >= self.MAX_SESSIONS:
                    raise SessionLimitError("too many sessions")

            self._sessions[
                session.session_id
            ] = session

            self._used_ids.add(
                session.session_id
            )

    def get(
        self,
        session_id: str,
    ) -> SecureSession:

        _validate_uuid(
            session_id,
            "session_id",
            require_v4=True,
        )

        with self._lock:

            session = self._sessions.get(
                session_id
            )

            if session is None:
                raise SessionNotFoundError(
                    "session not found"
                )

            return session

    def close_session(
        self,
        session_id: str,
    ) -> None:

        with self._lock:

            session = self.get(
                session_id
            )

            session.close()

    def close_sessions_for_peer(
        self,
        peer_device_id: str,
    ) -> int:

        _validate_uuid(
            peer_device_id,
            "peer_device_id",
        )

        closed = 0

        with self._lock:

            for session in self._sessions.values():

                if (
                    session.identity.peer_device_id
                    != peer_device_id
                ):
                    continue

                if session.state in TERMINAL_STATES:
                    continue

                session.close()

                closed += 1

        return closed

    def cleanup_inactive(self) -> int:

        with self._lock:

            inactive = [
                session_id

                for session_id, session
                in self._sessions.items()

                if session.state
                in TERMINAL_STATES
            ]

            for session_id in inactive:

                del self._sessions[
                    session_id
                ]

            return len(inactive)

    def __len__(self) -> int:

        with self._lock:

            return len(self._sessions)

    def find_for_peer(
        self,
        *,
        peer_user_id: str,
        peer_device_id: str,
    ) -> tuple[SecureSession, ...]:

        _validate_uuid(
            peer_user_id,
            "peer_user_id",
        )

        _validate_uuid(
            peer_device_id,
            "peer_device_id",
        )

        with self._lock:

            return tuple(
                session

                for session in self._sessions.values()

                if (
                    session.identity.peer_user_id
                    == peer_user_id

                    and session.identity.peer_device_id
                    == peer_device_id
                )
            )

    def _shutdown(self) -> int:

        with self._lock:

            self._closed = True

            return self.close_all()

    def close_all(self) -> int:

        closed = 0

        with self._lock:

            for session in self._sessions.values():

                if session.state in TERMINAL_STATES:

                    continue

                session.close()

                closed += 1

        return closed