from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from client.domain.context import AccountScope

from .constants import DEFAULT_SESSION_LIFETIME_SECONDS, MAX_MESSAGES_PER_DIRECTION
from .envelope import AuthenticatedHeader
from .errors import SessionIdentityError
from .frame_dispatcher import (
    FrameDispatcher,
    TransportNotice,
    TrustedKeyResolver,
    UnverifiedMessage,
)
from .handshake_orchestrator import HandshakeAction, HandshakeOrchestrator
from .secure_messaging import encrypt_secure_message, decrypt_secure_message
from .session import _validate_uuid
from .session_manager import SessionInfo, SessionManager


@dataclass(frozen=True, slots=True, repr=False)
class AuthenticatedMessage:

    header: AuthenticatedHeader
    plaintext: bytes
    unsigned_server_id: str | None
    unsigned_created_at: str | None


@dataclass(frozen=True, slots=True, repr=False)
class SenderEcho:
    """Untrusted transport data. Match the original envelope before updating outbox."""

    message: UnverifiedMessage


class MessagingAdapter:
    """One connection scope. Supply a local, nonblocking trusted-key lookup.

    Send any outgoing handshake frame before subsequent application frames.
    Local ACTIVE does not establish that the peer received the final proof.
    Retry the original envelope unchanged. Close the session on delivery failure.
    """

    def __init__(
        self,
        *,
        scope: AccountScope,
        local_device_id: str,
        signing_private_key: Ed25519PrivateKey,
        resolve_key: TrustedKeyResolver,
        lifetime_seconds: int = DEFAULT_SESSION_LIFETIME_SECONDS,
        max_messages: int = MAX_MESSAGES_PER_DIRECTION,
    ):

        if type(scope) is not AccountScope:
            raise SessionIdentityError("invalid account scope")

        self._scope = scope
        self._resolve_key = resolve_key

        self._manager = SessionManager(
            local_user_id=scope.account_id,
            local_device_id=local_device_id,
            lifetime_seconds=lifetime_seconds,
            max_messages=max_messages,
        )

        self._handshake = HandshakeOrchestrator(
            session_manager=self._manager,
            signing_private_key=signing_private_key,
        )

        self._dispatcher = FrameDispatcher(
            orchestrator=self._handshake,
            scope=scope,
            resolve_key=resolve_key,
        )

    def start_handshake(
        self,
        *,
        peer_user_id: str,
        peer_device_id: str,
    ) -> HandshakeAction:

        _validate_uuid(peer_user_id, "peer_user_id")
        _validate_uuid(peer_device_id, "peer_device_id")

        with self._manager._handshake_operation():

            return self._handshake.start_handshake(
                peer_user_id=peer_user_id,
                peer_device_id=peer_device_id,
                trusted_peer_signing_key=self._resolve_key(
                    self._scope, peer_user_id, peer_device_id
                ),
            )

    def receive_frame(
        self,
        raw_frame: str | bytes,
    ) -> HandshakeAction | TransportNotice | SenderEcho | AuthenticatedMessage:

        with self._manager._handshake_operation():

            result = self._dispatcher.dispatch(raw_frame)

            if not isinstance(result, UnverifiedMessage):
                return result

            envelope = result.envelope
            header = envelope.header

            session = self._manager.require_active_session(header.session_id)
            identity = session.identity

            if (
                header.sender_id == identity.local_user_id
                and header.sender_device_id == identity.local_device_id
                and header.recipient_id == identity.peer_user_id
                and header.recipient_device_id == identity.peer_device_id
            ):
                return SenderEcho(result)

            identity.validate_incoming_header(header)

            plaintext = decrypt_secure_message(
                session, session._peer_signing_key, envelope
            )

            return AuthenticatedMessage(
                header, plaintext, result.server_id, result.created_at
            )

    def encrypt_for_peer(
        self,
        *,
        peer_user_id: str,
        peer_device_id: str,
        plaintext: bytes,
        session_id: str | None = None,
    ) -> dict[str, Any]:

        with self._manager._handshake_operation():

            if session_id is None:

                session = self._manager.find_active_session(
                    peer_user_id=peer_user_id,
                    peer_device_id=peer_device_id,
                )

            else:

                session = self._manager.require_active_session(session_id)

                if (
                    session.identity.peer_user_id != peer_user_id
                    or session.identity.peer_device_id != peer_device_id
                ):
                    raise SessionIdentityError("wrong session peer")

            return encrypt_secure_message(
                session, self._handshake._signing_private_key, plaintext
            ).to_send_frame()

    def get_session_info(self, session_id: str) -> SessionInfo:

        return self._manager.get_session_info(session_id)

    def abort_handshake(self, session_id: str) -> bool:

        return self._handshake.abort_handshake(session_id)

    def close_session(self, session_id: str) -> None:

        self._manager.close_session(session_id)

    def invalidate_peer(self, peer_device_id: str) -> int:
        """Call when trust changes, before accepting new traffic."""

        return self.close_peer(peer_device_id)

    def close_peer(self, peer_device_id: str) -> int:

        return self._manager.close_sessions_for_peer(peer_device_id)

    def cleanup_inactive(self) -> int:

        return self._manager.cleanup_inactive()

    def close(self) -> int:

        return self._manager.close()
