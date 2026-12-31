"""Small, typed events for application/UI boundaries; no login credentials."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from client.application.context import ApplicationContractError, ContextStamp
from client.application.diagnostic_events import DiagnosticSummary
from client.application.messaging_events import MessagingEvent
from client.application.handshake_events import HandshakeIssue
from client.application.echo_events import EchoOutcome
from client.application.receive_events import ReceiveOutcome
from client.domain.context import normalize_uuid


class ConnectionState(StrEnum):
    DISCONNECTED = "disconnected"
    CONNECTING = "connecting"
    CONNECTED = "connected"


class FailureCode(StrEnum):
    CONNECTION_FAILED = "connection_failed"
    AUTHENTICATION_REQUIRED = "authentication_required"
    IDENTITY_UNAVAILABLE = "identity_unavailable"
    DEVICE_AUTHENTICATION_FAILED = "device_authentication_failed"
    DEVICE_AUTHENTICATION_TIMEOUT = "device_authentication_timeout"
    PROTOCOL_FAILED = "protocol_failed"
    STORAGE_FAILED = "storage_failed"


def _require_stamp(context: ContextStamp) -> None:
    if type(context) is not ContextStamp:
        raise ApplicationContractError("Events require a credential-free ContextStamp")


@dataclass(frozen=True, slots=True, repr=False)
class ConnectionChanged:
    """Network state; CONNECTED does not imply an authenticated Crypto Session."""

    context: ContextStamp
    state: ConnectionState

    def __post_init__(self) -> None:
        _require_stamp(self.context)
        if type(self.state) is not ConnectionState:
            raise ApplicationContractError("Connection state must be a ConnectionState")


@dataclass(frozen=True, slots=True, repr=False)
class FrameReceived:
    """Unverified raw transport input. Do not interpret it as authenticated text."""

    context: ContextStamp
    raw_frame: str | bytes

    def __post_init__(self) -> None:
        _require_stamp(self.context)
        if type(self.raw_frame) not in (str, bytes):
            raise ApplicationContractError("Received frame must be text or bytes")


@dataclass(frozen=True, slots=True, repr=False)
class MessageStored:
    """A local envelope was persisted; says nothing about trust or peer delivery."""

    context: ContextStamp
    message_id: str

    def __post_init__(self) -> None:
        _require_stamp(self.context)
        try:
            object.__setattr__(self, "message_id", normalize_uuid(self.message_id))
        except ValueError:
            raise ApplicationContractError("Stored message identifier must be a UUID") from None


@dataclass(frozen=True, slots=True, repr=False)
class OperationFailed:
    """UI-facing failure category; exclude remote detail and raw exceptions."""

    context: ContextStamp
    code: FailureCode

    def __post_init__(self) -> None:
        _require_stamp(self.context)
        if type(self.code) is not FailureCode:
            raise ApplicationContractError("Failure code must be a FailureCode")


ApplicationEvent = ConnectionChanged | FrameReceived | MessageStored | OperationFailed | MessagingEvent | HandshakeIssue | EchoOutcome | ReceiveOutcome | DiagnosticSummary
