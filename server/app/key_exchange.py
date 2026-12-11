import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.routing import RouteValidator, ServiceError
from app.schemas import ConfirmationPayload, HandshakePayload, KeyExchangeSend

HANDSHAKE_TTL_SECONDS = 3600


@dataclass(frozen=True)
class HandshakeRoute:
    initiator_user_id: uuid.UUID
    initiator_device_id: uuid.UUID
    responder_user_id: uuid.UUID
    responder_device_id: uuid.UUID

    def endpoints_for(self, role: str) -> tuple[uuid.UUID, uuid.UUID, uuid.UUID, uuid.UUID]:
        """回傳 (sender_user, sender_device, recipient_user, recipient_device)。"""
        if role == "initiator":
            return (self.initiator_user_id, self.initiator_device_id, self.responder_user_id, self.responder_device_id)
        return (self.responder_user_id, self.responder_device_id, self.initiator_user_id, self.initiator_device_id)


@dataclass(frozen=True)
class RelayTarget:
    recipient_id: uuid.UUID
    recipient_device_id: uuid.UUID
    session_id: uuid.UUID
    payload_type: str


class HandshakeRegistry:
    """以 session_id 記錄 Init 建立的裝置路由，供 Response 與 Confirmation 驗證方向；只存識別碼，不存金鑰材料。"""

    def __init__(self, ttl_seconds: float = HANDSHAKE_TTL_SECONDS, clock: Callable[[], float] = time.monotonic):
        self._ttl = ttl_seconds
        self._clock = clock
        self._routes: dict[uuid.UUID, tuple[HandshakeRoute, float]] = {}
        self._lock = threading.Lock()

    def register(self, session_id: uuid.UUID, route: HandshakeRoute) -> None:
        with self._lock:
            self._prune()
            current = self._routes.get(session_id)
            if current is not None and current[0] != route:
                raise ServiceError("session_conflict", "session_id already bound to another device pair")
            self._routes[session_id] = (route, self._clock() + self._ttl)

    def require(self, session_id: uuid.UUID) -> HandshakeRoute:
        with self._lock:
            self._prune()
            current = self._routes.get(session_id)
        if current is None:
            raise ServiceError("unknown_session", "no pending handshake for session_id")
        return current[0]

    def _prune(self) -> None:
        now = self._clock()
        for session_id in [key for key, (_, expires) in self._routes.items() if expires <= now]:
            del self._routes[session_id]


class KeyExchangeRelay:
    """驗證 Init / Response / Confirmation 的方向與身分後交由呼叫端轉送；不寫入訊息歷史。"""

    def __init__(self, session: Session, registry: HandshakeRegistry):
        self._routes = RouteValidator(session)
        self._registry = registry

    def authorize(self, sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, body: KeyExchangeSend) -> RelayTarget:
        self._routes.require_sender_device(sender_id, sender_device_id)
        self._routes.require_recipient(body.recipient_id)
        self._routes.require_recipient_device(body.recipient_id, body.recipient_device_id)
        payload = body.payload
        if isinstance(payload, HandshakePayload):
            self._authorize_handshake(sender_id, sender_device_id, body, payload)
        else:
            self._authorize_confirmation(sender_id, sender_device_id, body, payload)
        return RelayTarget(body.recipient_id, body.recipient_device_id, payload.session_id, payload.type)

    def _authorize_handshake(
        self, sender_id: uuid.UUID, sender_device_id: uuid.UUID, body: KeyExchangeSend, payload: HandshakePayload
    ) -> None:
        route = HandshakeRoute(
            payload.initiator_user_id,
            payload.initiator_device_id,
            payload.responder_user_id,
            payload.responder_device_id,
        )
        role = "initiator" if payload.type == "init" else "responder"
        self._require_direction(route, role, sender_id, sender_device_id, body)
        if payload.type == "init":
            self._registry.register(payload.session_id, route)
        elif self._registry.require(payload.session_id) != route:
            raise ServiceError("identity_mismatch", "response does not match the pending handshake")

    def _authorize_confirmation(
        self, sender_id: uuid.UUID, sender_device_id: uuid.UUID, body: KeyExchangeSend, payload: ConfirmationPayload
    ) -> None:
        route = self._registry.require(payload.session_id)
        self._require_direction(route, payload.role, sender_id, sender_device_id, body)

    @staticmethod
    def _require_direction(
        route: HandshakeRoute, role: str, sender_id: uuid.UUID, sender_device_id: uuid.UUID, body: KeyExchangeSend
    ) -> None:
        expected = route.endpoints_for(role)
        if expected != (sender_id, sender_device_id, body.recipient_id, body.recipient_device_id):
            raise ServiceError("identity_mismatch", "key exchange identity does not match the connection")


handshake_registry = HandshakeRegistry()
