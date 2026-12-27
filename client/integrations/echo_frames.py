"""Route by local device before crypto; parse with Member 3's public APIs.

Unknown/other-account-device broadcasts are ignored, never classified as local
echoes. A same-account different-device message addressed to this device remains
INCOMING and must pass normal crypto verification. No lookup, trust or replay
state changes happen here.
"""

from dataclasses import dataclass

from client.domain.context import AccountScope, normalize_uuid
from client.domain.echo import EchoStatus
from client.domain.messages import EnvelopeValidationError, MessageEnvelope
from client.protocol.canonical import strict_json_loads
from client.protocol.envelope import SecureMessageEnvelope
from client.protocol.errors import ProtocolError


@dataclass(frozen=True, slots=True, repr=False)
class EchoFrame:
    status: EchoStatus
    protected: SecureMessageEnvelope | None = None
    envelope: MessageEnvelope | None = None


def route_echo(scope: AccountScope, local_device_id: str, raw_frame: str | bytes) -> EchoFrame:
    try:
        frame = strict_json_loads(raw_frame)
        if type(frame) is not dict:
            raise ValueError
        if frame.get("type") != "message":
            return EchoFrame(EchoStatus.NOT_MESSAGE)
        data = frame.get("data")
        if type(data) is not dict:
            raise ValueError
        sending = (data.get("sender_id"), data.get("sender_device_id")) == (scope.account_id, local_device_id)
        receiving = (data.get("recipient_id"), data.get("recipient_device_id")) == (scope.account_id, local_device_id)
        if not sending and not receiving:
            return EchoFrame(EchoStatus.IGNORED)
        protected = SecureMessageEnvelope.from_receive_frame(frame)
        if not sending:
            return EchoFrame(EchoStatus.INCOMING)
        envelope = MessageEnvelope.from_message_out(data)
        if normalize_uuid(data["id"]) != data["id"]:
            raise ValueError
        return EchoFrame(EchoStatus.CANDIDATE, protected, envelope)
    except (ProtocolError, EnvelopeValidationError, ValueError, TypeError, KeyError, RecursionError, OverflowError):
        return EchoFrame(EchoStatus.INVALID)
