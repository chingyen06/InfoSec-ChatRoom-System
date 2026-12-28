"""Credential-free coordination outcomes, separate from cryptographic state."""

from dataclasses import dataclass
from enum import StrEnum

from client.application.context import ApplicationContractError, ContextStamp
from client.domain.context import normalize_uuid


class HandshakeFailure(StrEnum):
    NOT_CONFIGURED = "not_configured"
    UNTRUSTED = "untrusted"
    PEER_UNAVAILABLE = "peer_unavailable"
    KEY_MISMATCH = "key_mismatch"
    PROVIDER_FAILED = "provider_failed"
    TRUST_CHANGED = "trust_changed"
    TRUST_UNCONFIRMED = "trust_unconfirmed"
    TIMEOUT = "timeout"
    SEND_FAILED = "send_failed"
    CONNECTION_LOST = "connection_lost"
    PROTOCOL_FAILED = "protocol_failed"
    EVENTS_FAILED = "events_failed"
    NOT_READY = "not_ready"
    CLOSED = "closed"
    RESOURCE_LIMIT = "resource_limit"


@dataclass(frozen=True, slots=True, repr=False)
class HandshakeIssue:
    context: ContextStamp
    reason: HandshakeFailure
    session_id: str | None = None

    def __post_init__(self):
        if type(self.context) is not ContextStamp or self.context.device_id is None or type(self.reason) is not HandshakeFailure:
            raise ApplicationContractError("Handshake issues require a bound origin and a fixed failure reason")
        if self.session_id is not None:
            try:
                object.__setattr__(self, "session_id", normalize_uuid(self.session_id))
            except ValueError:
                raise ApplicationContractError("Handshake session identifier must be a UUID") from None
