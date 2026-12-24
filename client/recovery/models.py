"""Data models, validation, canonicalization, and backup envelope schemas."""

from __future__ import annotations

import base64
import binascii
import copy
import json
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from client.recovery.errors import BackupFormatError, RecoveryError, ValidationError

BACKUP_FORMAT_VERSION = 1
SCOPED_BACKUP_VERSION = 2
SCOPED_AAD_PREFIX = b"InfoSec-ChatRoom/P4/BackupHeader/v2\n"
BACKUP_ALGORITHM = "AES-256-GCM"
AAD_DOMAIN_PREFIX = b"InfoSec-ChatRoom/P4/BackupHeader/v1\n"
NONCE_LENGTH = 12
TAG_LENGTH = 16
KEY_LENGTH = 32
_MAX_KEY_ID_LENGTH = 256

_ENVELOPE_KEYS = frozenset(
    {
        "format_version",
        "algorithm",
        "backup_id",
        "owner_id",
        "created_at",
        "key_id",
        "nonce",
        "ciphertext",
    }
)

_MESSAGE_CORE_KEYS = frozenset(
    {"id", "sender_id", "recipient_id", "ciphertext", "nonce", "created_at"}
)


def utcnow() -> datetime:
    """Return the current timezone-aware UTC datetime."""
    return datetime.now(timezone.utc)


def normalize_uuid(value: Any, field_name: str = "id") -> uuid.UUID:
    """Validate and normalize a UUID or canonical UUID string."""
    if isinstance(value, bool):
        raise ValidationError(f"{field_name} must be a UUID, got bool")
    if isinstance(value, uuid.UUID):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValidationError(f"{field_name} cannot be empty")
        try:
            return uuid.UUID(text)
        except ValueError as exc:
            raise ValidationError(f"{field_name} is not a valid UUID: {value!r}") from exc
    raise ValidationError(f"{field_name} must be a UUID or UUID string, got {type(value).__name__}")


def normalize_timestamp(value: Any, field_name: str = "created_at") -> datetime:
    """Validate an aware datetime or ISO-8601 string and convert to UTC."""
    dt: datetime
    if isinstance(value, datetime):
        dt = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValidationError(f"{field_name} cannot be empty")
        if text.endswith(("Z", "z")):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValidationError(f"{field_name} is not valid ISO-8601: {value!r}") from exc
    else:
        raise ValidationError(
            f"{field_name} must be a datetime or ISO-8601 string, got {type(value).__name__}"
        )

    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValidationError(f"{field_name} must include timezone information")
    try:
        return dt.astimezone(timezone.utc)
    except (OverflowError, ValueError) as exc:
        # e.g. "0001-01-01T00:00:00+01:00" or "9999-12-31T23:59:59-01:00" fall outside
        # datetime's range once shifted to UTC.
        raise ValidationError(f"{field_name} is out of the representable UTC range: {value!r}") from exc


def format_timestamp_utc(dt: datetime) -> str:
    """Format a timezone-aware datetime as fixed-width UTC ISO-8601 ending in 'Z'."""
    utc_dt = normalize_timestamp(dt, "timestamp")
    return utc_dt.isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonical_json_str(obj: Any) -> str:
    """Serialize an object to deterministic canonical JSON (disallowing NaN/Infinity)."""
    try:
        return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    except (TypeError, ValueError, RecursionError) as exc:
        raise ValidationError(f"Object is not valid canonical JSON: {exc}") from exc


def canonical_json_bytes(obj: Any) -> bytes:
    """Encode canonical JSON as UTF-8 bytes."""
    try:
        return canonical_json_str(obj).encode("utf-8")
    except UnicodeEncodeError as exc:
        # Lone surrogates (e.g. "\ud800") survive json.dumps but cannot be UTF-8 encoded.
        raise ValidationError(f"Object contains text that cannot be encoded as UTF-8: {exc}") from exc


def _require_utf8_encodable(value: str, field_name: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValidationError(f"{field_name} contains text that cannot be encoded as UTF-8") from exc


def normalize_extensions(value: Any) -> dict[str, Any]:
    """Validate and deep-copy an extensions mapping containing JSON-safe values."""
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValidationError("extensions must be a mapping")
    cleaned: dict[str, Any] = {}
    for k, v in value.items():
        if not isinstance(k, str):
            raise ValidationError("extensions keys must be strings")
        try:
            cleaned[k] = copy.deepcopy(v)
        except RecursionError as exc:
            raise ValidationError("extensions value is nested too deeply") from exc
    # Round-trip through canonical UTF-8 JSON to reject NaN, Infinity, non-JSON types, and
    # lone surrogates.
    canonical = canonical_json_bytes(cleaned)
    try:
        parsed = json.loads(canonical)
    except (ValueError, RecursionError) as exc:
        raise ValidationError(f"extensions could not be round-tripped as JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ValidationError("extensions must serialize to a JSON object")
    return parsed


@dataclass(frozen=True)
class AccountContext:
    """Trusted local account context scoping backup, recovery, and sync."""

    account_id: uuid.UUID
    device_id: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "account_id", normalize_uuid(self.account_id, "account_id"))
        if self.device_id is not None:
            if not isinstance(self.device_id, str) or not self.device_id.strip():
                raise ValidationError("device_id must be a non-empty string when provided")
            object.__setattr__(self, "device_id", self.device_id.strip())


@dataclass(frozen=True)
class MessageRecord:
    """Normalized message record preserving all MessageOut fields plus extensions."""

    id: uuid.UUID
    sender_id: uuid.UUID
    recipient_id: uuid.UUID
    ciphertext: str
    created_at: datetime
    nonce: str | None = None
    extensions: dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "id", normalize_uuid(self.id, "id"))
        object.__setattr__(self, "sender_id", normalize_uuid(self.sender_id, "sender_id"))
        object.__setattr__(self, "recipient_id", normalize_uuid(self.recipient_id, "recipient_id"))
        if not isinstance(self.ciphertext, str):
            raise ValidationError("ciphertext must be a string")
        if self.nonce is not None and not isinstance(self.nonce, str):
            raise ValidationError("nonce must be a string or None")
        # Reject lone surrogates (e.g. from JSON "\ud800") up front so dry-run validation and
        # the real import/backup agree, instead of failing later at storage time.
        _require_utf8_encodable(self.ciphertext, "ciphertext")
        if self.nonce is not None:
            _require_utf8_encodable(self.nonce, "nonce")
        object.__setattr__(self, "created_at", normalize_timestamp(self.created_at, "created_at"))
        object.__setattr__(self, "extensions", normalize_extensions(self.extensions))

    def belongs_to(self, owner_id: uuid.UUID) -> bool:
        """Return True if owner_id is either the sender or recipient of this message."""
        normalized = normalize_uuid(owner_id, "owner_id")
        return self.sender_id == normalized or self.recipient_id == normalized

    def differing_fields(self, other: MessageRecord) -> tuple[str, ...]:
        """Return field names whose normalized values differ from another MessageRecord."""
        diffs: list[str] = []
        if self.id != other.id:
            diffs.append("id")
        if self.sender_id != other.sender_id:
            diffs.append("sender_id")
        if self.recipient_id != other.recipient_id:
            diffs.append("recipient_id")
        if self.ciphertext != other.ciphertext:
            diffs.append("ciphertext")
        if self.nonce != other.nonce:
            diffs.append("nonce")
        if self.created_at != other.created_at:
            diffs.append("created_at")
        if canonical_json_str(self.extensions) != canonical_json_str(other.extensions):
            diffs.append("extensions")
        return tuple(diffs)

    def content_equals(self, other: MessageRecord) -> bool:
        """Return True iff every normalized field (including extensions) matches."""
        return len(self.differing_fields(other)) == 0

    def to_dict(self) -> dict[str, Any]:
        """Serialize to canonical dictionary representation."""
        return {
            "id": str(self.id),
            "sender_id": str(self.sender_id),
            "recipient_id": str(self.recipient_id),
            "ciphertext": self.ciphertext,
            "nonce": self.nonce,
            "created_at": format_timestamp_utc(self.created_at),
            "extensions": copy.deepcopy(self.extensions),
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
        *,
        allow_extra_as_extensions: bool = False,
    ) -> MessageRecord:
        """Construct and validate a MessageRecord from a mapping."""
        if not isinstance(data, Mapping):
            raise ValidationError("Message payload must be a mapping")
        missing = [k for k in _MESSAGE_CORE_KEYS if k not in data]
        if missing:
            raise ValidationError(f"Message missing required field(s): {', '.join(sorted(missing))}")

        known_keys = _MESSAGE_CORE_KEYS | {"extensions"}
        extra_keys = set(data.keys()) - known_keys
        if extra_keys and not allow_extra_as_extensions:
            raise ValidationError(f"Unexpected message field(s): {', '.join(sorted(extra_keys))}")

        ext = normalize_extensions(data.get("extensions"))
        if extra_keys:
            for key in sorted(extra_keys):
                if key in ext:
                    raise ValidationError(f"Duplicate extension field {key!r} collides with extensions")
                ext[key] = data[key]
            ext = normalize_extensions(ext)

        return cls(
            id=data["id"],
            sender_id=data["sender_id"],
            recipient_id=data["recipient_id"],
            ciphertext=data["ciphertext"],
            nonce=data["nonce"],
            created_at=data["created_at"],
            extensions=ext,
        )

    @classmethod
    def from_message_out(cls, data: Mapping[str, Any]) -> MessageRecord:
        """Parse a server MessageOut-like mapping, preserving unknown future fields in extensions."""
        return cls.from_dict(data, allow_extra_as_extensions=True)


@dataclass(frozen=True)
class MessageConflict:
    """Describes a message ID collision where normalized contents differ."""

    message_id: uuid.UUID
    source: str
    differing_fields: tuple[str, ...]


@dataclass(frozen=True)
class BatchImportResult:
    """Outcome of a transactional repository message import."""

    inserted: int
    skipped: int
    conflicts: tuple[MessageConflict, ...] = ()
    dry_run: bool = False


@dataclass(frozen=True)
class BackupHeader:
    """Unencrypted backup metadata authenticated via AES-GCM AAD."""

    format_version: int
    algorithm: str
    backup_id: uuid.UUID
    owner_id: uuid.UUID
    created_at: datetime
    key_id: str
    scope_id: str | None = None

    def __post_init__(self) -> None:
        if type(self.format_version) is not int or self.format_version not in (BACKUP_FORMAT_VERSION, SCOPED_BACKUP_VERSION):
            raise BackupFormatError(f"Unsupported backup format_version: {self.format_version!r}")
        if self.format_version == SCOPED_BACKUP_VERSION:
            if (type(self.scope_id) is not str or len(self.scope_id) != 64
                    or any(c not in "0123456789abcdef" for c in self.scope_id)):
                raise BackupFormatError("Invalid backup scope")
        elif self.scope_id is not None:
            raise BackupFormatError("Unexpected backup scope")
        if not isinstance(self.algorithm, str) or self.algorithm != BACKUP_ALGORITHM:
            raise BackupFormatError(f"Unsupported backup algorithm: {self.algorithm!r}")
        try:
            object.__setattr__(self, "backup_id", normalize_uuid(self.backup_id, "backup_id"))
            object.__setattr__(self, "owner_id", normalize_uuid(self.owner_id, "owner_id"))
            object.__setattr__(self, "created_at", normalize_timestamp(self.created_at, "created_at"))
        except ValidationError as exc:
            raise BackupFormatError(str(exc)) from exc
        if not isinstance(self.key_id, str) or not self.key_id.strip():
            raise BackupFormatError("key_id must be a non-empty string")
        key_id = self.key_id.strip()
        # key_id reaches the BackupKeyProvider before AEAD verification, so keep it a short,
        # printable, UTF-8-encodable identifier.
        if len(key_id) > _MAX_KEY_ID_LENGTH or not key_id.isprintable():
            raise BackupFormatError(
                f"key_id must be printable and at most {_MAX_KEY_ID_LENGTH} characters"
            )
        try:
            key_id.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise BackupFormatError("key_id is not valid UTF-8 text") from exc
        object.__setattr__(self, "key_id", key_id)

    def to_dict(self) -> dict[str, Any]:
        """Serialize header fields to a JSON-ready dictionary."""
        return {
            "format_version": self.format_version,
            "algorithm": self.algorithm,
            "backup_id": str(self.backup_id),
            "owner_id": str(self.owner_id),
            "created_at": format_timestamp_utc(self.created_at),
            "key_id": self.key_id,
            **({"scope_id": self.scope_id} if self.scope_id is not None else {}),
        }

    def canonical_aad_bytes(self) -> bytes:
        """Return the canonical AAD byte string binding all header fields."""
        prefix = SCOPED_AAD_PREFIX if self.format_version == SCOPED_BACKUP_VERSION else AAD_DOMAIN_PREFIX
        return prefix + canonical_json_bytes(self.to_dict())


def _decode_strict_base64(value: Any, field_name: str) -> bytes:
    if not isinstance(value, str) or not value:
        raise BackupFormatError(f"{field_name} must be a non-empty Base64 string")
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise BackupFormatError(f"{field_name} contains invalid Base64") from exc


@dataclass(frozen=True)
class BackupEnvelope:
    """Versioned encrypted backup file structure."""

    header: BackupHeader
    nonce_b64: str
    ciphertext_b64: str

    def __post_init__(self) -> None:
        nonce_bytes = _decode_strict_base64(self.nonce_b64, "nonce")
        if len(nonce_bytes) != NONCE_LENGTH:
            raise BackupFormatError(f"nonce must decode to {NONCE_LENGTH} bytes")
        ciphertext_bytes = _decode_strict_base64(self.ciphertext_b64, "ciphertext")
        if len(ciphertext_bytes) < TAG_LENGTH:
            raise BackupFormatError("ciphertext is shorter than required authentication tag")

    @property
    def nonce(self) -> bytes:
        return _decode_strict_base64(self.nonce_b64, "nonce")

    @property
    def ciphertext(self) -> bytes:
        return _decode_strict_base64(self.ciphertext_b64, "ciphertext")

    @classmethod
    def from_raw_crypto(cls, header: BackupHeader, nonce: bytes, ciphertext: bytes) -> BackupEnvelope:
        """Construct an envelope from raw nonce and ciphertext+tag bytes."""
        if not isinstance(nonce, bytes) or len(nonce) != NONCE_LENGTH:
            raise BackupFormatError(f"nonce must be {NONCE_LENGTH} bytes")
        if not isinstance(ciphertext, bytes) or len(ciphertext) < TAG_LENGTH:
            raise BackupFormatError("ciphertext is shorter than required authentication tag")
        return cls(
            header=header,
            nonce_b64=base64.b64encode(nonce).decode("ascii"),
            ciphertext_b64=base64.b64encode(ciphertext).decode("ascii"),
        )

    def to_dict(self) -> dict[str, Any]:
        payload = self.header.to_dict()
        payload["nonce"] = self.nonce_b64
        payload["ciphertext"] = self.ciphertext_b64
        return payload

    def to_bytes(self) -> bytes:
        """Serialize the complete backup envelope to canonical UTF-8 JSON bytes."""
        return canonical_json_bytes(self.to_dict())

    @classmethod
    def from_bytes(cls, raw: bytes) -> BackupEnvelope:
        """Strictly parse and validate a backup envelope from raw bytes.

        The envelope is untrusted until AEAD verification succeeds, so every parsing or
        validation failure must surface as BackupFormatError (a RecoveryError), never as a
        bare ValueError / RecursionError / OverflowError / TypeError.
        """
        if not isinstance(raw, (bytes, bytearray)) or len(raw) == 0:
            raise BackupFormatError("Backup data is empty")
        try:
            return cls._from_bytes_unchecked(raw)
        except RecoveryError:
            raise
        except (ValueError, TypeError, RecursionError, OverflowError) as exc:
            # ValueError covers UnicodeDecodeError, JSONDecodeError, and int-digit-limit errors;
            # RecursionError covers deeply nested JSON such as b"[" * 200_000.
            raise BackupFormatError(f"Backup envelope is malformed: {type(exc).__name__}") from exc

    @classmethod
    def _from_bytes_unchecked(cls, raw: bytes | bytearray) -> BackupEnvelope:
        text = bytes(raw).decode("utf-8")
        obj = json.loads(text)

        if not isinstance(obj, dict):
            raise BackupFormatError("Backup envelope must be a JSON object")

        keys = set(obj.keys())
        scoped = obj.get("format_version") == SCOPED_BACKUP_VERSION
        expected = _ENVELOPE_KEYS | {"scope_id"} if scoped else _ENVELOPE_KEYS
        if keys != expected:
            missing = sorted(expected - keys)
            extra = sorted(keys - expected)
            raise BackupFormatError(
                f"Backup envelope fields mismatch (missing={missing}, extra={extra})"
            )

        header = BackupHeader(
            format_version=obj["format_version"],
            algorithm=obj["algorithm"],
            backup_id=obj["backup_id"],
            owner_id=obj["owner_id"],
            created_at=obj["created_at"],
            key_id=obj["key_id"],
            scope_id=obj.get("scope_id"),
        )
        envelope = cls(
            header=header,
            nonce_b64=obj["nonce"],
            ciphertext_b64=obj["ciphertext"],
        )
        if scoped and envelope.to_bytes() != raw:
            raise BackupFormatError("Noncanonical scoped backup")
        return envelope


@dataclass(frozen=True)
class BackupConfig:
    """Configurable safety limits for backup creation and restoration."""

    max_backup_bytes: int = 10 * 1024 * 1024
    max_messages: int = 100_000

    def __post_init__(self) -> None:
        if type(self.max_backup_bytes) is not int or self.max_backup_bytes <= 0:
            raise ValidationError("max_backup_bytes must be a positive integer")
        if type(self.max_messages) is not int or self.max_messages < 0:
            raise ValidationError("max_messages must be a non-negative integer")


@dataclass(frozen=True)
class BackupResult:
    """Summary returned after creating an encrypted backup."""

    backup_id: uuid.UUID
    owner_id: uuid.UUID
    key_id: str
    created_at: datetime
    message_count: int
    bytes_written: int
    storage_ref: str


class RecoveryStatus(str, Enum):
    """Execution status of a backup restoration run."""

    SUCCEEDED = "SUCCEEDED"
    DRY_RUN_SUCCEEDED = "DRY_RUN_SUCCEEDED"
    FAILED = "FAILED"


@dataclass(frozen=True)
class RecoveryResult:
    """Summary returned after restoring (or dry-running) a backup."""

    status: RecoveryStatus
    backup_id: uuid.UUID
    owner_id: uuid.UUID
    key_id: str
    total_in_backup: int
    inserted: int
    skipped: int
    conflicts: tuple[MessageConflict, ...]
    dry_run: bool


class RecoveryMode(str, Enum):
    """Distinguishes same-device local recovery from cross-device recovery."""

    SAME_DEVICE = "SAME_DEVICE"
    CROSS_DEVICE = "CROSS_DEVICE"


class RecoveryRequestStatus(str, Enum):
    """Lifecycle states for a recovery request."""

    PENDING_AUTH = "PENDING_AUTH"
    AUTHORIZED = "AUTHORIZED"
    RESTORING = "RESTORING"
    COMPLETED = "COMPLETED"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"


@dataclass(frozen=True)
class AuthorizationDecision:
    """Decision returned by a RecoveryAuthorizer implementation."""

    authorized: bool
    reason: str
    authorization_ref: str | None = None
    authorized_by_device_id: str | None = None
    decided_at: datetime = field(default_factory=utcnow)

    def __post_init__(self) -> None:
        if not isinstance(self.authorized, bool):
            raise ValidationError("authorized must be a bool")
        if not isinstance(self.reason, str) or not self.reason.strip():
            raise ValidationError("reason must be a non-empty string")
        object.__setattr__(self, "decided_at", normalize_timestamp(self.decided_at, "decided_at"))


@dataclass(frozen=True)
class RecoveryRequest:
    """Tracked state for a same-device or cross-device recovery request."""

    request_id: uuid.UUID
    account_id: uuid.UUID
    target_device_id: str
    mode: RecoveryMode
    status: RecoveryRequestStatus
    backup_ref: str | None
    created_at: datetime
    updated_at: datetime
    authorization_ref: str | None = None
    failure_reason: str | None = None
    result: RecoveryResult | None = None


@dataclass(frozen=True)
class SyncCheckpoint:
    """Persisted resume position for a remote message source."""

    owner_id: uuid.UUID
    source_name: str
    cursor: str | None
    updated_at: datetime
    is_complete_history: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(self, "owner_id", normalize_uuid(self.owner_id, "owner_id"))
        if not isinstance(self.source_name, str) or not self.source_name.strip():
            raise ValidationError("source_name must be a non-empty string")
        object.__setattr__(self, "source_name", self.source_name.strip())
        if self.cursor is not None and not isinstance(self.cursor, str):
            raise ValidationError("cursor must be a string or None")
        object.__setattr__(self, "updated_at", normalize_timestamp(self.updated_at, "updated_at"))
        if not isinstance(self.is_complete_history, bool):
            raise ValidationError("is_complete_history must be a bool")


@dataclass(frozen=True)
class RemoteMessagePage:
    """A single page returned by a RemoteMessageSource."""

    messages: tuple[MessageRecord, ...]
    next_cursor: str | None
    has_more: bool
    is_complete_history: bool = True

    def __post_init__(self) -> None:
        # Materialize once: a generator/iterator would otherwise be exhausted by the first
        # consumer (validation) and silently import nothing while the checkpoint advances.
        if isinstance(self.messages, (str, bytes, Mapping)):
            raise ValidationError("messages must be a sequence of MessageRecord")
        try:
            materialized = tuple(self.messages)
        except TypeError as exc:
            raise ValidationError("messages must be an iterable of MessageRecord") from exc
        object.__setattr__(self, "messages", materialized)
        if self.next_cursor is not None and not isinstance(self.next_cursor, str):
            raise ValidationError("next_cursor must be a string or None")
        if not isinstance(self.has_more, bool):
            raise ValidationError("has_more must be a bool")
        if not isinstance(self.is_complete_history, bool):
            raise ValidationError("is_complete_history must be a bool")


@dataclass(frozen=True)
class SyncResult:
    """Summary returned by SyncManager.sync."""

    owner_id: uuid.UUID
    source_name: str
    pages_fetched: int
    inserted: int
    skipped: int
    conflicts: tuple[MessageConflict, ...]
    final_cursor: str | None
    completed: bool
    is_complete_history: bool
    # IDs whose remote copy differed from the local copy only in `extensions`; the local
    # copy was kept (first-write-wins for extension metadata) instead of failing the sync.
    extensions_divergent: tuple[uuid.UUID, ...] = ()
