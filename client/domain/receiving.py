"""Receive persistence outcomes; no plaintext or cryptographic objects."""

from enum import StrEnum


class ReceiveStatus(StrEnum):
    CANDIDATE = "candidate"
    DELIVERED = "delivered"
    DUPLICATE = "duplicate"
    PENDING_SAVE_FAILED = "pending_save_failed"
    STATE_SAVE_FAILED = "state_save_failed"
    RECOVERY_REQUIRED = "recovery_required"
    MISSING_KEYS = "missing_keys"
    REJECTED = "rejected"
    REPLAY_REJECTED = "replay_rejected"
    DELIVERY_UNCERTAIN = "delivery_uncertain"
    BUFFER_FULL = "buffer_full"
    CONFLICT = "conflict"
    INVALID = "invalid"
    IGNORED = "ignored"
    NOT_INCOMING = "not_incoming"


class ReceiveCompletion(StrEnum):
    VERIFIED = "verified"
    MISSING_KEYS = "missing_keys"
    REJECTED = "rejected"
    REPLAY_REJECTED = "replay_rejected"
    UNCERTAIN = "uncertain"


PROCESSING = "receive_processing"
UNCERTAIN = "receive_uncertain"
COMPLETION_STATES = {
    ReceiveCompletion.VERIFIED: ("verified", "decrypted", None),
    ReceiveCompletion.MISSING_KEYS: ("missing_key", "missing_key", "receive_missing_keys"),
    ReceiveCompletion.REJECTED: ("rejected", "failed", "receive_rejected"),
    ReceiveCompletion.REPLAY_REJECTED: ("rejected", "failed", "receive_replay_rejected"),
    ReceiveCompletion.UNCERTAIN: ("pending", "pending", UNCERTAIN),
}
