"""Messaging events contain application data, never protocol/key objects.

Plaintext is an in-memory delivery only. Consumers must check the origin before
using queued events, clear them at logout, and never serialize or log plaintext.
Unsigned server metadata must not be treated as authenticated message identity.
"""

from dataclasses import dataclass

from client.application.context import ApplicationContractError, ContextStamp


def _origin(context):
    if type(context) is not ContextStamp or context.device_id is None:
        raise ApplicationContractError("Messaging events require a device-bound credential-free origin")


@dataclass(frozen=True, slots=True, repr=False)
class SessionSnapshot:
    session_id: str
    peer_user_id: str
    peer_device_id: str
    role: str
    state: str
    sent_count: int
    highest_received_sequence: int


@dataclass(frozen=True, slots=True, repr=False)
class HandshakeProgress:
    """Local state; ACTIVE does not prove that the peer received the final frame."""

    context: ContextStamp
    session: SessionSnapshot
    outgoing_frame: str | None

    def __post_init__(self):
        _origin(self.context)


@dataclass(frozen=True, slots=True, repr=False)
class MessageReference:
    """Unauthenticated; match it against an exact Outbox row before showing a reason."""

    recipient_device_id: str
    session_id: str
    sequence: int


@dataclass(frozen=True, slots=True, repr=False)
class RemoteNotice:
    """Unauthenticated ACK/error metadata; never establishes trust or delivery."""

    context: ContextStamp
    kind: str
    session_id: str | None
    payload_type: str | None
    code: str | None
    ref: MessageReference | None = None

    def __post_init__(self):
        _origin(self.context)


@dataclass(frozen=True, slots=True, repr=False)
class SenderEchoReceived:
    """Untrusted original input; requires exact Outbox matching before acknowledgement."""

    context: ContextStamp
    session_id: str
    raw_frame: str | bytes
    unsigned_server_id: str | None
    unsigned_created_at: str | None

    def __post_init__(self):
        _origin(self.context)


@dataclass(frozen=True, slots=True, repr=False)
class MessageHeader:
    session_id: str
    sender_id: str
    sender_device_id: str
    recipient_id: str
    recipient_device_id: str
    sequence: int
    message_type: str
    version: int


@dataclass(frozen=True, slots=True, repr=False)
class PlaintextReceived:
    """Verified by the injected adapter; storage and delivery are separate steps."""

    context: ContextStamp
    header: MessageHeader
    plaintext: bytes
    raw_frame: str | bytes
    unsigned_server_id: str | None
    unsigned_created_at: str | None

    def __post_init__(self):
        _origin(self.context)
        if type(self.plaintext) is not bytes:
            raise ApplicationContractError("Authenticated plaintext must be bytes")


@dataclass(frozen=True, slots=True, repr=False)
class EncryptedFramePrepared:
    """Persist this original encrypted frame before sending; no send happened here."""

    context: ContextStamp
    session_id: str
    peer_user_id: str
    peer_device_id: str
    raw_frame: str

    def __post_init__(self):
        _origin(self.context)


MessagingEvent = HandshakeProgress | RemoteNotice | SenderEchoReceived | PlaintextReceived | EncryptedFramePrepared
