"""Validate prepared send frames through Member 3's public envelope parser.

This is structural validation, not signature verification. Preserve the exact
wire text; never reconstruct a retry by serializing the parsed envelope again.
"""

from dataclasses import dataclass

from client.application.context import ApplicationContractError
from client.application.messaging_events import EncryptedFramePrepared
from client.domain.context import AccountScope
from client.protocol.canonical import strict_json_loads
from client.protocol.envelope import SecureMessageEnvelope
from client.protocol.errors import ProtocolError


@dataclass(frozen=True, slots=True, repr=False)
class OutgoingMetadata:
    session_id: str
    peer_id: str
    recipient_device_id: str
    sequence: int


def parse_outgoing(scope: AccountScope, sender_device_id: str, raw_frame: str) -> SecureMessageEnvelope:
    try:
        if type(scope) is not AccountScope or type(sender_device_id) is not str or type(raw_frame) is not str:
            raise ValueError
        frame = strict_json_loads(raw_frame)
        if (type(frame) is not dict or set(frame) != {"v", "type", "data"}
                or type(frame["v"]) is not int or frame["v"] != 1 or frame["type"] != "message"
                or type(frame["data"]) is not dict or set(frame["data"]) != {
                    "version", "session_id", "recipient_id", "recipient_device_id", "sequence", "nonce", "ciphertext", "signature"}):
            raise ValueError
        envelope = SecureMessageEnvelope.from_dict({**frame["data"], "type": "message",
                                                    "sender_id": scope.account_id, "sender_device_id": sender_device_id})
        return envelope
    except (ProtocolError, ValueError, TypeError, RecursionError, OverflowError):
        raise ApplicationContractError("Outbox requires a complete version 2 encrypted send frame") from None


def inspect_frame(scope: AccountScope, sender_device_id: str, raw_frame: str) -> OutgoingMetadata:
    header = parse_outgoing(scope, sender_device_id, raw_frame).header
    return OutgoingMetadata(header.session_id, header.recipient_id, header.recipient_device_id, header.sequence)


def inspect_prepared(frame: EncryptedFramePrepared) -> OutgoingMetadata:
    if type(frame) is not EncryptedFramePrepared:
        raise ApplicationContractError("Outbox requires a prepared encrypted frame")
    metadata = inspect_frame(frame.context.scope, frame.context.device_id, frame.raw_frame)
    if (metadata.session_id, metadata.peer_id, metadata.recipient_device_id) != (
            frame.session_id, frame.peer_user_id, frame.peer_device_id):
        raise ApplicationContractError("Prepared frame metadata does not match its encrypted header")
    return metadata
