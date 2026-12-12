from __future__ import annotations

from dataclasses import dataclass
from threading import RLock

from .constants import (
    DEFAULT_SESSION_LIFETIME_SECONDS,
    MAX_MESSAGES_PER_DIRECTION,
)

from .session import (
    SessionIdentity,
    SessionRole,
    SessionState,
    SecureSession,
    SessionRegistry,
    _validate_uuid,
)

from .errors import (
    SessionIdentityError,
    SessionStateError,
    SessionExpiredError,
    SessionNotFoundError,
    SessionLimitError,

    AmbiguousSessionError,
    SessionManagerClosedError,
)

from contextlib import contextmanager

@dataclass(frozen=True, slots=True)
class SessionInfo:

    session_id: str

    local_user_id: str
    local_device_id: str

    peer_user_id: str
    peer_device_id: str

    role: SessionRole

    state: SessionState

    sent_count: int

    highest_received_sequence: int

    @classmethod
    def from_session(
        cls,
        session: SecureSession,
    ) -> SessionInfo:

        identity = session.identity

        return cls(
            session_id=identity.session_id,

            local_user_id=identity.local_user_id,

            local_device_id=identity.local_device_id,

            peer_user_id=identity.peer_user_id,

            peer_device_id=identity.peer_device_id,

            role=identity.role,

            state=session.state,

            sent_count=session.sent_count,

            highest_received_sequence=(
                session.highest_received_sequence
            ),
        )

class SessionManager:

    def __init__(
        self,
        *,
        local_user_id: str,
        local_device_id: str,

        lifetime_seconds: int = (
            DEFAULT_SESSION_LIFETIME_SECONDS
        ),

        max_messages: int = (
            MAX_MESSAGES_PER_DIRECTION
        ),

        replay_window_size: int = 64,
    ):

        _validate_uuid(
            local_user_id,
            "local_user_id",
        )

        _validate_uuid(
            local_device_id,
            "local_device_id",
        )

        if (
            type(lifetime_seconds) is not int

            or not 1 <= lifetime_seconds
            <= 2**31 - 1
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

        if (
            type(replay_window_size) is not int

            or not 1 <= replay_window_size <= 4096
        ):

            raise SessionStateError(
                "invalid replay window size"
            )

        self._local_user_id = local_user_id

        self._local_device_id = local_device_id

        self._lifetime_seconds = lifetime_seconds

        self._max_messages = max_messages

        self._replay_window_size = replay_window_size

        self._registry = SessionRegistry(

            local_user_id=local_user_id,

            local_device_id=local_device_id,
        )

        self._closed = False

        self._lock = RLock()

        self._close_callbacks = []
        self._cleanup_pending = None

    @property
    def local_user_id(self) -> str:

        return self._local_user_id

    @property
    def local_device_id(self) -> str:

        return self._local_device_id

    @property
    def closed(self) -> bool:

        with self._lock:

            return self._closed

    def _require_open_unlocked(self) -> None:

        if self._closed:

            raise SessionManagerClosedError(
                "session manager is closed"
            )

    def _create_session_unlocked(
        self,
        identity: SessionIdentity,
    ) -> SecureSession:

        self._require_open_unlocked()

        return SecureSession(

            identity,

            lifetime_seconds=(
                self._lifetime_seconds
            ),

            max_messages=(
                self._max_messages
            ),

            replay_window_size=(
                self._replay_window_size
            ),
        )
    
    def create_initiator_session(
        self,
        *,
        peer_user_id: str,
        peer_device_id: str,
    ) -> SecureSession:

        with self._lock:

            self._require_open_unlocked()

            identity = (
                SessionIdentity.create_initiator(

                    local_user_id=(
                        self._local_user_id
                    ),

                    local_device_id=(
                        self._local_device_id
                    ),

                    peer_user_id=peer_user_id,

                    peer_device_id=peer_device_id,
                )
            )

            return self._create_session_unlocked(
                identity
            )

    def create_responder_session(
        self,
        *,
        session_id: str,

        peer_user_id: str,

        peer_device_id: str,
    ) -> SecureSession:

        with self._lock:

            self._require_open_unlocked()

            identity = SessionIdentity(

                session_id=session_id,

                local_user_id=(
                    self._local_user_id
                ),

                local_device_id=(
                    self._local_device_id
                ),

                peer_user_id=peer_user_id,

                peer_device_id=peer_device_id,

                role=SessionRole.RESPONDER,
            )

            return self._create_session_unlocked(
                identity
            )

    def get_handshake_registry(
        self,
    ) -> SessionRegistry:

        with self._lock:

            self._require_open_unlocked()

            return self._registry

    def get_session(
        self,
        session_id: str,
    ) -> SecureSession:

        with self._lock:

            self._require_open_unlocked()

            return self._registry.get(
                session_id
            )

    def get_session_info(
        self,
        session_id: str,
    ) -> SessionInfo:

        with self._lock:

            session = self.get_session(
                session_id
            )

            return SessionInfo.from_session(
                session
            )

    def require_active_session(
        self,
        session_id: str,
    ) -> SecureSession:

        with self._lock:

            session = self.get_session(
                session_id
            )

            state = session.state

            if state == SessionState.EXPIRED:

                raise SessionExpiredError(
                    "session has expired"
                )

            if state != SessionState.ACTIVE:

                raise SessionStateError(
                    "session is not active"
                )

            return session

    def find_active_session(
        self,
        *,
        peer_user_id: str,
        peer_device_id: str,
    ) -> SecureSession:

        with self._lock:

            self._require_open_unlocked()

            sessions = self._registry.find_for_peer(

                peer_user_id=peer_user_id,

                peer_device_id=peer_device_id,
            )

            active = [

                session

                for session in sessions

                if session.state
                == SessionState.ACTIVE
            ]

            if not active:

                raise SessionNotFoundError(
                    "no active session for peer"
                )

            if len(active) != 1:

                raise AmbiguousSessionError(
                    "multiple active sessions for peer"
                )

            return active[0]

    def close_session(
        self,
        session_id: str,
    ) -> None:

        with self._lock:

            self._require_open_unlocked()

            self._registry.close_session(
                session_id
            )

            if self._cleanup_pending is not None:
                self._cleanup_pending()

    def close_sessions_for_peer(
        self,
        peer_device_id: str,
    ) -> int:

        with self._lock:

            self._require_open_unlocked()

            count = self._registry.close_sessions_for_peer(
                peer_device_id
            )

            if self._cleanup_pending is not None:
                self._cleanup_pending()

            return count

    def cleanup_inactive(
        self,
    ) -> int:

        with self._lock:

            self._require_open_unlocked()

            if self._cleanup_pending is not None:
                self._cleanup_pending()

            return self._registry.cleanup_inactive()

    def close(self) -> int:

        with self._lock:

            if self._closed:
                return 0

            self._closed = True

            closed_count = (
                self._registry._shutdown()
            )

            self._registry.cleanup_inactive()

            callbacks = tuple(
                self._close_callbacks
            )

            self._close_callbacks.clear()
            self._cleanup_pending = None

            for callback in callbacks:
                callback()

            return closed_count

    @contextmanager
    def _handshake_operation(self):

        with self._lock:

            self._require_open_unlocked()

            yield

    def _register_close_callback(
        self,
        callback,
    ) -> None:

        with self._lock:

            self._require_open_unlocked()

            self._close_callbacks.append(
                callback
            )

    