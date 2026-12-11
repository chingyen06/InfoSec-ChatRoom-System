from __future__ import annotations

from typing import Any

from .canonical import strict_json_loads

from .constants import (
    FRAME_VERSION,
    KEY_EXCHANGE_TYPE,
    HANDSHAKE_INIT,
    HANDSHAKE_RESPONSE,
    CONFIRMATION_TYPE,
)

from .handshake import (
    HandshakeMessage,
    validate_handshake_identity,
)

from .confirmation import ConfirmationMessage

from .session import (
    SessionIdentity,
    SessionRole,
)

from .errors import (
    KeyExchangeFrameValidationError,
    KeyExchangeFrameIdentityError,
)


KeyExchangePayload = (
    HandshakeMessage | ConfirmationMessage
)


FRAME_FIELDS = frozenset({
    "v",
    "type",
    "data",
})


RECEIVE_DATA_FIELDS = frozenset({
    "sender_id",
    "sender_device_id",
    "recipient_id",
    "recipient_device_id",
    "payload",
})

def _validate_payload_context(
    payload: KeyExchangePayload,
    identity: SessionIdentity,
    *,
    outgoing: bool,
) -> None:

    if type(identity) is not SessionIdentity:

        raise KeyExchangeFrameIdentityError(
            "invalid session identity"
        )

    if type(payload) not in (
        HandshakeMessage,
        ConfirmationMessage,
    ):

        raise KeyExchangeFrameValidationError(
            "invalid key exchange payload"
        )

    if payload.session_id != identity.session_id:

        raise KeyExchangeFrameIdentityError(
            "session identifier mismatch"
        )

    if outgoing:

        expected_role = identity.role

    else:

        expected_role = (
            SessionRole.RESPONDER
            if identity.role == SessionRole.INITIATOR
            else SessionRole.INITIATOR
        )

    if type(payload) is HandshakeMessage:

        validate_handshake_identity(
            payload,
            identity,
        )

        actual_role = (
            SessionRole.INITIATOR
            if payload.type == HANDSHAKE_INIT
            else SessionRole.RESPONDER
        )

    else:

        actual_role = payload.role

    if actual_role != expected_role:

        raise KeyExchangeFrameIdentityError(
            "key exchange direction mismatch"
        )

def build_key_exchange_send_frame(
    identity: SessionIdentity,
    payload: KeyExchangePayload,
) -> dict[str, Any]:
    """
    Construct a client-to-server key exchange frame.

    This function does not perform network I/O
    or cryptographic verification.
    """

    _validate_payload_context(
        payload,
        identity,
        outgoing=True,
    )

    return {
        "v": FRAME_VERSION,

        "type": KEY_EXCHANGE_TYPE,

        "data": {
            "recipient_id": identity.peer_user_id,

            "recipient_device_id": (
                identity.peer_device_id
            ),

            "payload": payload.to_dict(),
        },
    }

def parse_key_exchange_receive_frame(
    raw_frame: str | bytes,
    identity: SessionIdentity,
) -> KeyExchangePayload:
    """
    Parse a server-to-client key exchange frame.

    Validate structure, routing identity,
    session identifier and message direction.

    Cryptographic verification must still be
    performed by the handshake controller.
    """

    if type(identity) is not SessionIdentity:

        raise KeyExchangeFrameIdentityError(
            "invalid session identity"
        )

    frame = strict_json_loads(raw_frame)

    if type(frame) is not dict:

        raise KeyExchangeFrameValidationError(
            "invalid key exchange frame"
        )

    if set(frame) != FRAME_FIELDS:

        raise KeyExchangeFrameValidationError(
            "invalid frame fields"
        )

    if (
        type(frame["v"]) is not int
        or frame["v"] != FRAME_VERSION
    ):

        raise KeyExchangeFrameValidationError(
            "unsupported frame version"
        )

    if frame["type"] != KEY_EXCHANGE_TYPE:

        raise KeyExchangeFrameValidationError(
            "invalid frame type"
        )

    data = frame["data"]

    if (
        type(data) is not dict
        or set(data) != RECEIVE_DATA_FIELDS
    ):

        raise KeyExchangeFrameValidationError(
            "invalid key exchange data fields"
        )

    expected_route = {
        "sender_id": identity.peer_user_id,

        "sender_device_id": identity.peer_device_id,

        "recipient_id": identity.local_user_id,

        "recipient_device_id": identity.local_device_id,
    }

    for field, expected in expected_route.items():

        if (
            type(data[field]) is not str
            or data[field] != expected
        ):

            raise KeyExchangeFrameIdentityError(
                f"invalid routing identity: {field}"
            )

    payload_data = data["payload"]

    if type(payload_data) is not dict:

        raise KeyExchangeFrameValidationError(
            "invalid payload object"
        )

    payload_type = payload_data.get("type")

    if payload_type in (
        HANDSHAKE_INIT,
        HANDSHAKE_RESPONSE,
    ):

        payload = HandshakeMessage.from_dict(
            payload_data
        )

    elif payload_type == CONFIRMATION_TYPE:

        payload = ConfirmationMessage.from_dict(
            payload_data
        )

    else:

        raise KeyExchangeFrameValidationError(
            "unsupported key exchange payload"
        )

    _validate_payload_context(
        payload,
        identity,
        outgoing=False,
    )

    return payload
