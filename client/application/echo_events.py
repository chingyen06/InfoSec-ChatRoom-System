"""Only a durable matching Echo establishes the server's storage assertion."""

from dataclasses import dataclass

from client.application.context import ContextStamp
from client.domain.echo import EchoStatus


@dataclass(frozen=True, slots=True, repr=False)
class EchoOutcome:
    context: ContextStamp
    status: EchoStatus
    local_id: str | None = None
    server_message_id: str | None = None
    unsigned_created_at: str | None = None
