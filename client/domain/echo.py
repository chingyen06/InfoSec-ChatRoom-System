"""Sender Echo outcomes. CONFIRMED means a matching server storage assertion.

It does not authenticate server metadata, prove peer delivery/decryption or mark
anything as read. Neither outcomes nor their repr expose raw ciphertext.
"""

from dataclasses import dataclass
from enum import StrEnum


class EchoStatus(StrEnum):
    CANDIDATE = "candidate"
    CONFIRMED = "confirmed"
    DUPLICATE = "duplicate"
    NOT_FOUND = "not_found"
    NOT_ATTEMPTED = "not_attempted"
    NOT_CONFIRMABLE = "not_confirmable"
    MISMATCH = "mismatch"
    CONFLICT = "conflict"
    INVALID = "invalid"
    IGNORED = "ignored"
    INCOMING = "incoming"
    NOT_MESSAGE = "not_message"
    STORAGE_FAILED = "storage_failed"


@dataclass(frozen=True, slots=True, repr=False)
class EchoReceipt:
    status: EchoStatus
    local_id: str | None = None
    server_message_id: str | None = None
    unsigned_created_at: str | None = None
