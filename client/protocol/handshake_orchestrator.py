from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric import (
    ed25519,
)

from .constants import (
    HANDSHAKE_INIT,
    HANDSHAKE_RESPONSE,
)

from .session import (
    SecureSession,
    SessionRole,
    SessionState,
    TERMINAL_STATES,
)

from .session_manager import (
    SessionManager,
    SessionInfo,
)

from .handshake import (
    HandshakeMessage,
    InitiatorHandshake,
    respond_to_handshake,
)

from .session_keys import (
    establish_session_keys,
)

from .confirmation import (
    ConfirmationMessage,
    KeyConfirmationController,
)

from .handshake_frames import (
    build_key_exchange_send_frame,
    parse_key_exchange_receive_frame,
)

from .errors import (
    SessionStateError,
    SessionNotFoundError,
    HandshakeStateError,
    HandshakeValidationError,
    ConfirmationStateError,
    InvalidSigningKeyError,
    InvalidVerificationKeyError,
    DuplicateSessionError,
    SessionLimitError,
)

@dataclass(frozen=True, slots=True, repr=False)
class HandshakeAction:

    session: SessionInfo

    outgoing_frame: dict[str, Any] | None

@dataclass(slots=True, repr=False)
class _PendingHandshake:

    session: SecureSession

    trusted_peer_signing_key: (
        ed25519.Ed25519PublicKey
    )

    initiator: InitiatorHandshake | None = None

    confirmation: (
        KeyConfirmationController | None
    ) = None

    def abort(self) -> None:

        if self.initiator is not None:

            self.initiator.abort()

            self.initiator = None

        if self.confirmation is not None:

            self.confirmation.abort()

            self.confirmation = None

        self.session.close()

class HandshakeOrchestrator:

    def __init__(
        self,
        *,
        session_manager: SessionManager,

        signing_private_key: (
            ed25519.Ed25519PrivateKey
        ),
    ):

        if type(session_manager) is not SessionManager:

            raise SessionStateError(
                "invalid session manager"
            )

        if not isinstance(
            signing_private_key,
            ed25519.Ed25519PrivateKey,
        ):

            raise InvalidSigningKeyError(
                "invalid local signing key"
            )

        self._manager = session_manager

        self._signing_private_key = (
            signing_private_key
        )

        self._pending: dict[
            str,
            _PendingHandshake,
        ] = {}

        self._closed = False

        with self._manager._handshake_operation():

            if self._manager._cleanup_pending is not None:
                raise SessionStateError("manager already has an orchestrator")

            self._manager._cleanup_pending = self._cleanup_pending

            self._manager._register_close_callback(
                self._on_manager_closed
            )

    def _require_open(self) -> None:

        if self._closed:

            raise SessionStateError(
                "handshake orchestrator is closed"
            )

    @staticmethod
    def _validate_peer_key(public_key) -> None:

        if not isinstance(
            public_key,
            ed25519.Ed25519PublicKey,
        ):

            raise InvalidVerificationKeyError(
                "invalid trusted peer signing key"
            )

    def _get_pending(
        self,
        session_id: str,
    ) -> _PendingHandshake:

        session = self._manager.get_session(
            session_id
        )

        pending = self._pending.get(
            session_id
        )

        if pending is None:

            raise HandshakeStateError(
                "no pending handshake"
            )

        if pending.session is not session:

            raise HandshakeStateError(
                "handshake session mismatch"
            )

        return pending

    def _abort_pending(
        self,
        session_id: str,
    ) -> bool:

        pending = self._pending.pop(
            session_id,
            None,
        )

        if pending is None:

            return False

        pending.abort()

        return True

    @staticmethod
    def _action(
        session: SecureSession,
        frame: dict[str, Any] | None = None,
    ) -> HandshakeAction:

        return HandshakeAction(
            session=SessionInfo.from_session(
                session
            ),
            outgoing_frame=frame,
        )

    @property
    def pending_count(self) -> int:

        with self._manager._handshake_operation():

            self._require_open()

            return len(self._pending)

    def start_handshake(
        self,
        *,
        peer_user_id: str,

        peer_device_id: str,

        trusted_peer_signing_key: (
            ed25519.Ed25519PublicKey
        ),
    ) -> HandshakeAction:

        with self._manager._handshake_operation():

            self._require_open()

            self._validate_peer_key(
                trusted_peer_signing_key
            )

            self._require_capacity()

            session = (
                self._manager.create_initiator_session(

                    peer_user_id=peer_user_id,

                    peer_device_id=peer_device_id,
                )
            )

            controller = InitiatorHandshake(

                session,

                self._manager.get_handshake_registry(),

                self._signing_private_key,

                trusted_peer_signing_key,
            )

            pending = _PendingHandshake(

                session=session,

                trusted_peer_signing_key=(
                    trusted_peer_signing_key
                ),

                initiator=controller,
            )

            try:

                initiation = controller.start()

                frame = build_key_exchange_send_frame(
                    session.identity,
                    initiation,
                )

                self._pending[session.session_id] = (
                    pending
                )

                return self._action(
                    session,
                    frame,
                )

            except Exception:

                pending.abort()

                self._pending.pop(
                    session.session_id,
                    None,
                )

                raise

    def handle_handshake_init(
        self,
        *,
        raw_frame: str | bytes,

        session_id: str,

        peer_user_id: str,

        peer_device_id: str,

        trusted_peer_signing_key: (
            ed25519.Ed25519PublicKey
        ),
    ) -> HandshakeAction:

        with self._manager._handshake_operation():

            self._require_open()

            self._validate_peer_key(
                trusted_peer_signing_key
            )

            if session_id in self._pending:

                raise DuplicateSessionError(
                    "handshake already pending"
                )

            self._require_capacity()

            session = (
                self._manager.create_responder_session(

                    session_id=session_id,

                    peer_user_id=peer_user_id,

                    peer_device_id=peer_device_id,
                )
            )

            initiation = parse_key_exchange_receive_frame(

                raw_frame,

                session.identity,
            )

            if (
                type(initiation) is not HandshakeMessage

                or initiation.type != HANDSHAKE_INIT
            ):

                raise HandshakeValidationError(
                    "expected handshake initiation"
                )

            pending = _PendingHandshake(

                session=session,

                trusted_peer_signing_key=(
                    trusted_peer_signing_key
                ),
            )

            try:

                response, result = respond_to_handshake(

                    initiation,

                    session,

                    self._manager.get_handshake_registry(),

                    self._signing_private_key,

                    trusted_peer_signing_key,
                )

                keys = establish_session_keys(
                    session,
                    result,
                )

                pending.confirmation = (
                    KeyConfirmationController(
                        session,
                        keys,
                    )
                )

                frame = build_key_exchange_send_frame(
                    session.identity,
                    response,
                )

                self._pending[session.session_id] = (
                    pending
                )

                return self._action(
                    session,
                    frame,
                )

            except Exception:

                pending.abort()

                self._pending.pop(
                    session.session_id,
                    None,
                )

                raise

    def handle_handshake_response(
        self,
        *,
        session_id: str,

        raw_frame: str | bytes,
    ) -> HandshakeAction:

        with self._manager._handshake_operation():

            self._require_open()

            pending = self._get_pending(
                session_id
            )

            session = pending.session

            if (
                session.identity.role
                != SessionRole.INITIATOR

                or pending.initiator is None

                or session.state
                != SessionState.NEGOTIATING
            ):

                raise HandshakeStateError(
                    "unexpected handshake response"
                )

            response = parse_key_exchange_receive_frame(

                raw_frame,

                session.identity,
            )

            if (
                type(response) is not HandshakeMessage

                or response.type
                != HANDSHAKE_RESPONSE
            ):

                raise HandshakeValidationError(
                    "expected handshake response"
                )

            try:

                result = pending.initiator.finish(
                    response
                )

                pending.initiator = None

                keys = establish_session_keys(
                    session,
                    result,
                )

                pending.confirmation = (
                    KeyConfirmationController(
                        session,
                        keys,
                    )
                )

                confirmation = (
                    pending.confirmation.start()
                )

                frame = build_key_exchange_send_frame(

                    session.identity,

                    confirmation,
                )

                return self._action(
                    session,
                    frame,
                )

            except Exception:

                self._abort_pending(
                    session_id
                )

                raise

    def handle_confirmation(
        self,
        *,
        session_id: str,

        raw_frame: str | bytes,
    ) -> HandshakeAction:

        with self._manager._handshake_operation():

            self._require_open()

            pending = self._get_pending(
                session_id
            )

            session = pending.session

            controller = pending.confirmation

            if (
                controller is None

                or session.state
                != SessionState.CONFIRMING
            ):

                raise ConfirmationStateError(
                    "no pending key confirmation"
                )

            confirmation = (
                parse_key_exchange_receive_frame(

                    raw_frame,

                    session.identity,
                )
            )

            if type(confirmation) is not ConfirmationMessage:

                raise HandshakeValidationError(
                    "expected confirmation payload"
                )

            try:

                frame = None

                if (
                    session.identity.role
                    == SessionRole.RESPONDER
                ):

                    response = controller.respond(
                        confirmation
                    )

                    frame = (
                        build_key_exchange_send_frame(

                            session.identity,

                            response,
                        )
                    )

                else:

                    controller.finish(
                        confirmation
                    )

                self._pending.pop(
                    session_id
                )

                pending.confirmation = None

                with session._lock:

                    if session.state == SessionState.ACTIVE:
                        session._peer_signing_key = (
                            pending.trusted_peer_signing_key
                        )

                return self._action(
                    session,
                    frame,
                )

            except Exception:

                self._abort_pending(
                    session_id
                )

                session.close()

                raise

    def abort_handshake(
        self,
        session_id: str,
    ) -> bool:

        with self._manager._handshake_operation():

            self._require_open()

            return self._abort_pending(
                session_id
            )

    def cleanup_inactive(self) -> int:

        with self._manager._handshake_operation():

            self._require_open()

            count = self._cleanup_pending()

            self._manager.cleanup_inactive()

            return count

    def _cleanup_pending(self) -> int:
        """Called under the manager lock, including on direct manager cleanup."""

        inactive = [

            session_id

            for session_id, pending
            in self._pending.items()

            if pending.session.state
            in TERMINAL_STATES
        ]

        for session_id in inactive:

            self._abort_pending(
                session_id
            )

        return len(inactive)

    def _require_capacity(self) -> None:
        # Pending sessions share the session lifetime. Never evict an active one.
        if len(self._pending) >= 64:
            self._cleanup_pending()

            if len(self._pending) >= 64:
                raise SessionLimitError("too many pending handshakes")

    def _on_manager_closed(self) -> None:

        self._closed = True

        for session_id in tuple(
            self._pending
        ):

            self._abort_pending(
                session_id
            )

        self._signing_private_key = None

    def close(self) -> int:

        return self._manager.close()
    