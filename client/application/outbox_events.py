"""Locally correlated, unsigned server hints; never delivery or trust decisions."""

from dataclasses import dataclass

from client.application.context import ContextStamp


@dataclass(frozen=True, slots=True, repr=False)
class OutboxNotice:
    context: ContextStamp
    local_id: str
    peer_id: str
    recipient_device_id: str
    session_id: str
    sequence: int
    attempt_count: int  # Local observation, not a server-authenticated attempt ID.
    code: str
