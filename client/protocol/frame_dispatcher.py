from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from client.domain.context import AccountScope

from .canonical import strict_json_loads
from .constants import (
    FRAME_VERSION,
    KEY_EXCHANGE_TYPE,
    MESSAGE_TYPE,
    HANDSHAKE_INIT,
    HANDSHAKE_RESPONSE,
    CONFIRMATION_TYPE,
)
from .envelope import SecureMessageEnvelope, _validate_sequence
from .errors import (
    InvalidFieldError,
    InvalidVerificationKeyError,
    SessionIdentityError,
)
from .handshake_frames import FRAME_FIELDS, RECEIVE_DATA_FIELDS
from .handshake_orchestrator import HandshakeAction, HandshakeOrchestrator
from .session import _validate_uuid


TrustedKeyResolver = Callable[
    [AccountScope, str, str], Ed25519PublicKey | None
]

_PAYLOAD_TYPES = (
    HANDSHAKE_INIT,
    HANDSHAKE_RESPONSE,
    CONFIRMATION_TYPE,
)


@dataclass(frozen=True, slots=True, repr=False)
class ErrorReference:
    """Unauthenticated pointer to the message a server error answers."""

    recipient_device_id: str
    session_id: str
    sequence: int

    def __post_init__(self):

        _validate_uuid(self.recipient_device_id, "recipient_device_id")
        _validate_uuid(self.session_id, "session_id", require_v4=True)
        _validate_sequence(self.sequence)


_REFERENCE_FIELDS = {"recipient_device_id", "session_id", "sequence"}


@dataclass(frozen=True, slots=True, repr=False)
class TransportNotice:
    """Unauthenticated. Never change session state based on a notice."""

    kind: str
    session_id: str | None = None
    payload_type: str | None = None
    code: str | None = None
    ref: ErrorReference | None = None


@dataclass(frozen=True, slots=True, repr=False)
class UnverifiedMessage:

    envelope: SecureMessageEnvelope
    server_id: str | None
    created_at: str | None


def _notice(frame: dict) -> TransportNotice:

    if frame["type"] == "error":

        if set(frame) - {"ref"} != {"v", "type", "code", "detail"} or any(
            type(frame[name]) is not str or not frame[name]
            for name in ("code", "detail")
        ):
            raise InvalidFieldError("invalid error notice")

        ref = None

        if "ref" in frame:
            if type(frame["ref"]) is not dict or set(frame["ref"]) != _REFERENCE_FIELDS:
                raise InvalidFieldError("invalid error reference")
            ref = ErrorReference(**frame["ref"])

        return TransportNotice("error", code=frame["code"], ref=ref)

    data = frame.get("data")

    if (
        set(frame) != FRAME_FIELDS
        or type(data) is not dict
        or set(data) != {"session_id", "payload_type"}
        or data["payload_type"] not in _PAYLOAD_TYPES
    ):
        raise InvalidFieldError("invalid acknowledgement")

    _validate_uuid(data["session_id"], "session_id", require_v4=True)

    return TransportNotice("key_exchange_ack", **data)


class FrameDispatcher:

    def __init__(
        self,
        *,
        orchestrator: HandshakeOrchestrator,
        scope: AccountScope,
        resolve_key: TrustedKeyResolver,
    ):

        manager = orchestrator._manager

        if type(scope) is not AccountScope or scope.account_id != manager.local_user_id:
            raise SessionIdentityError("invalid local account")

        if not callable(resolve_key):
            raise InvalidVerificationKeyError("missing trusted key resolver")

        self._scope = scope
        self._resolve_key = resolve_key
        self._orchestrator = orchestrator

    def dispatch(
        self,
        raw_frame: str | bytes,
    ) -> HandshakeAction | TransportNotice | UnverifiedMessage:

        frame = strict_json_loads(raw_frame)

        if (
            type(frame) is not dict
            or type(frame.get("v")) is not int
            or frame["v"] != FRAME_VERSION
            or type(frame.get("type")) is not str
        ):
            raise InvalidFieldError("invalid frame")

        kind = frame["type"]

        if kind in ("error", "key_exchange_ack"):
            return _notice(frame)

        if kind == MESSAGE_TYPE:

            envelope = SecureMessageEnvelope.from_receive_frame(frame)
            data = frame["data"]

            for name in ("id", "created_at"):
                if name in data and type(data[name]) is not str:
                    raise InvalidFieldError("invalid server metadata")

            return UnverifiedMessage(
                envelope, data.get("id"), data.get("created_at")
            )

        data = frame.get("data")

        if (
            kind != KEY_EXCHANGE_TYPE
            or set(frame) != FRAME_FIELDS
            or type(data) is not dict
            or set(data) != RECEIVE_DATA_FIELDS
            or type(data["payload"]) is not dict
        ):
            raise InvalidFieldError("invalid key exchange frame")

        payload = data["payload"]
        session_id = payload.get("session_id")
        _validate_uuid(session_id, "session_id", require_v4=True)

        orchestrator = self._orchestrator
        manager = orchestrator._manager

        if (
            data["recipient_id"] != manager.local_user_id
            or data["recipient_device_id"] != manager.local_device_id
        ):
            raise SessionIdentityError("wrong recipient")

        if payload.get("type") == HANDSHAKE_INIT:

            user = data["sender_id"]
            device = data["sender_device_id"]

            _validate_uuid(user, "sender_id")
            _validate_uuid(device, "sender_device_id")

            return orchestrator.handle_handshake_init(
                raw_frame=raw_frame,
                session_id=session_id,
                peer_user_id=user,
                peer_device_id=device,
                trusted_peer_signing_key=self._resolve_key(
                    self._scope, user, device
                ),
            )

        if payload.get("type") == HANDSHAKE_RESPONSE:
            return orchestrator.handle_handshake_response(
                session_id=session_id, raw_frame=raw_frame
            )

        if payload.get("type") == CONFIRMATION_TYPE:
            return orchestrator.handle_confirmation(
                session_id=session_id, raw_frame=raw_frame
            )

        raise InvalidFieldError("unsupported key exchange payload")
