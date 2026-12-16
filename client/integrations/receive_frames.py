"""Structural incoming validation before pending storage; no trust decisions."""

from dataclasses import dataclass

from client.domain.context import normalize_uuid
from client.domain.echo import EchoStatus
from client.domain.messages import EnvelopeValidationError, MessageEnvelope
from client.domain.receiving import ReceiveStatus
from client.integrations.echo_frames import route_echo
from client.protocol.canonical import strict_json_loads
from client.protocol.constants import TAG_LENGTH
from client.protocol.envelope import SecureMessageEnvelope
from client.protocol.errors import ProtocolError


@dataclass(frozen=True, slots=True, repr=False)
class IncomingFrame:
    status: ReceiveStatus
    envelope: MessageEnvelope | None = None
    plaintext_bound: int = 0


def inspect_incoming(context, raw):
    routed = route_echo(context.scope, context.device_id, raw)
    if routed.status == EchoStatus.IGNORED:
        return IncomingFrame(ReceiveStatus.IGNORED)
    if routed.status == EchoStatus.INVALID:
        return IncomingFrame(ReceiveStatus.INVALID)
    if routed.status != EchoStatus.INCOMING:
        return IncomingFrame(ReceiveStatus.NOT_INCOMING)
    try:
        payload = strict_json_loads(raw)["data"]
        envelope = MessageEnvelope.from_message_out(payload)
        if normalize_uuid(payload["id"]) != payload["id"]:
            raise ValueError
        # Already structurally validated by route_echo; use its public parser
        # result to reserve memory before crypto can commit replay acceptance.
        protected = SecureMessageEnvelope.from_message_out(payload)
        return IncomingFrame(ReceiveStatus.CANDIDATE, envelope, len(protected.ciphertext) - TAG_LENGTH)
    except (ProtocolError, EnvelopeValidationError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        return IncomingFrame(ReceiveStatus.INVALID)
