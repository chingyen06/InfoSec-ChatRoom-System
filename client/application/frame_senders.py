"""Attribute one inbound frame to its sender, so a rejection has an owner.

The server stamps the sender of every relayed frame. The value only decides whose
budget a rejection uses; it never grants trust and never replaces verification.
"""

from contextvars import ContextVar

from client.protocol.canonical import strict_json_loads
from client.protocol.errors import ProtocolError

# Every sender without a trusted key shares one budget: accounts are free to create.
STRANGERS = "strangers"

# Set by the receive loop for the frame it is handling; None means "not from a peer".
current_sender = ContextVar("current_sender", default=None)


def frame_sender(context, raw):
    """(user_id, device_id) of the peer that sent this frame; None if no peer did.

    A relayed frame without a usable sender still counts as a peer's, never as ours.
    """
    try:
        frame = strict_json_loads(raw)
        if type(frame) is not dict or frame.get("type") not in ("message", "key_exchange"):
            return None
        data = frame.get("data")
        sender = (data.get("sender_id"), data.get("sender_device_id")) if type(data) is dict else ()
    except (ProtocolError, ValueError, TypeError, RecursionError, OverflowError):
        return None
    if len(sender) != 2 or any(type(value) is not str for value in sender):
        return "", ""
    return None if sender == (context.scope.account_id, context.device_id) else sender
