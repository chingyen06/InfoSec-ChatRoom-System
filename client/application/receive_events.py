"""Receive progress metadata. Plaintext uses only in-memory PlaintextReceived."""

from dataclasses import dataclass

from client.application.context import ContextStamp
from client.domain.receiving import ReceiveStatus


@dataclass(frozen=True, slots=True, repr=False)
class ReceiveOutcome:
    context: ContextStamp
    status: ReceiveStatus
    message_id: str | None = None
