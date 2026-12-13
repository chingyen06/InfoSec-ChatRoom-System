from __future__ import annotations

import uuid

from dataclasses import dataclass
from collections.abc import Mapping
from typing import Any

from client.crypto.serialization import (
    encode_base64,
    decode_base64,
)

from .constants import (
    FRAME_VERSION,
    MESSAGE_VERSION,
    MESSAGE_TYPE,
    NONCE_LENGTH,
    TAG_LENGTH,
    SIGNATURE_LENGTH,
    MAX_SEQUENCE_NUMBER,
    MAX_CIPHERTEXT_CHARS,
    MAX_CIPHERTEXT_BYTES,
    HEADER_FIELDS,
    PAYLOAD_FIELDS,
    SERVER_METADATA_FIELDS,
)

from .errors import (
    InvalidFieldError,
    InvalidMessageTypeError,
    UnsupportedVersionError,
    MissingFieldError,
    UnexpectedFieldError,
)


def _validate_uuid(
    value: str,
    field_name: str,
) -> None:
    """Validate canonical UUID strings."""

    if type(value) is not str:
        raise InvalidFieldError(
            f"{field_name} must be a UUID string"
        )

    try:
        parsed = uuid.UUID(value)

    except ValueError:
        raise InvalidFieldError(
            f"{field_name} must be a valid UUID"
        ) from None

    if str(parsed) != value:
        raise InvalidFieldError(
            f"{field_name} must use canonical UUID format"
        )


def _validate_sequence(value: int) -> None:
    """Validate unsigned 64-bit sequence numbers."""

    if type(value) is not int:
        raise InvalidFieldError(
            "sequence must be an integer"
        )

    if not 1 <= value <= MAX_SEQUENCE_NUMBER:
        raise InvalidFieldError(
            "sequence is outside the valid range"
        )


def _validate_bytes(
    value: bytes,
    field_name: str,
    *,
    expected_length: int | None = None,
    min_length: int | None = None,
    max_length: int | None = None,
) -> None:
    """Validate raw cryptographic bytes."""

    if type(value) is not bytes:
        raise InvalidFieldError(
            f"{field_name} must be bytes"
        )

    if (
        expected_length is not None
        and len(value) != expected_length
    ):
        raise InvalidFieldError(
            f"{field_name} has invalid length"
        )

    if (
        min_length is not None
        and len(value) < min_length
    ):
        raise InvalidFieldError(
            f"{field_name} is too short"
        )

    if (
        max_length is not None
        and len(value) > max_length
    ):
        raise InvalidFieldError(
            f"{field_name} is too long"
        )


def _validate_fields(
    data: Mapping[str, Any],
    required: frozenset[str],
    optional: frozenset[str] = frozenset(),
) -> None:
    """Reject missing and unexpected fields."""

    if not isinstance(data, Mapping):
        raise InvalidFieldError(
            "envelope must be a mapping"
        )

    if any(type(key) is not str for key in data):
        raise InvalidFieldError(
            "field names must be strings"
        )

    fields = set(data.keys())

    if required - fields:
        raise MissingFieldError(
            "required envelope fields are missing"
        )

    if fields - required - optional:
        raise UnexpectedFieldError(
            "unexpected envelope fields"
        )


def _decode_field(
    value: str,
    field_name: str,
    *,
    max_chars: int,
) -> bytes:
    """Decode canonical Base64 without leaking input."""

    if type(value) is not str:
        raise InvalidFieldError(
            f"{field_name} must be Base64 text"
        )

    if len(value) > max_chars:
        raise InvalidFieldError(
            f"{field_name} exceeds maximum length"
        )

    try:
        return decode_base64(value)

    except (TypeError, ValueError):
        raise InvalidFieldError(
            f"{field_name} contains invalid Base64"
        ) from None


@dataclass(frozen=True, slots=True, repr=False)
class AuthenticatedHeader:
    """
    Metadata protected by AAD and digital signatures.

    Structural validation does not establish trust.
    """

    session_id: str

    sender_id: str
    sender_device_id: str

    recipient_id: str
    recipient_device_id: str

    sequence: int

    type: str = MESSAGE_TYPE
    version: int = MESSAGE_VERSION

    def __post_init__(self) -> None:

        if (
            type(self.type) is not str
            or self.type != MESSAGE_TYPE
        ):
            raise InvalidMessageTypeError(
                "unsupported message type"
            )

        if (
            type(self.version) is not int
            or self.version != MESSAGE_VERSION
        ):
            raise UnsupportedVersionError(
                "unsupported message version"
            )

        _validate_uuid(
            self.session_id,
            "session_id",
        )

        session_uuid = uuid.UUID(self.session_id)

        if (
            session_uuid.version != 4
            or session_uuid.variant != uuid.RFC_4122
        ):
            raise InvalidFieldError(
                "session_id must be a UUIDv4"
            )

        _validate_uuid(
            self.sender_id,
            "sender_id",
        )

        _validate_uuid(
            self.sender_device_id,
            "sender_device_id",
        )

        _validate_uuid(
            self.recipient_id,
            "recipient_id",
        )

        _validate_uuid(
            self.recipient_device_id,
            "recipient_device_id",
        )

        _validate_sequence(self.sequence)

    def to_dict(self) -> dict[str, Any]:
        """Return authenticated header fields."""

        return {
            "type": self.type,
            "version": self.version,
            "session_id": self.session_id,
            "sender_id": self.sender_id,
            "sender_device_id": self.sender_device_id,
            "recipient_id": self.recipient_id,
            "recipient_device_id": self.recipient_device_id,
            "sequence": self.sequence,
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
    ) -> AuthenticatedHeader:
        """Create a validated header."""

        _validate_fields(data, HEADER_FIELDS)

        return cls(**dict(data))


@dataclass(frozen=True, slots=True, repr=False)
class SecureMessageEnvelope:
    """
    Structurally validated encrypted message.

    This model does not verify digital signatures,
    authentication tags, session state or replay state.
    """

    header: AuthenticatedHeader

    nonce: bytes
    ciphertext: bytes
    signature: bytes

    def __post_init__(self) -> None:

        if type(self.header) is not AuthenticatedHeader:
            raise InvalidFieldError(
                "header must be an AuthenticatedHeader"
            )

        _validate_bytes(
            self.nonce,
            "nonce",
            expected_length=NONCE_LENGTH,
        )

        _validate_bytes(
            self.ciphertext,
            "ciphertext",
            min_length=TAG_LENGTH,
            max_length=MAX_CIPHERTEXT_BYTES,
        )

        _validate_bytes(
            self.signature,
            "signature",
            expected_length=SIGNATURE_LENGTH,
        )

    def to_dict(self) -> dict[str, Any]:
        """Return the complete cryptographic envelope."""

        return {
            **self.header.to_dict(),

            "nonce": encode_base64(
                self.nonce
            ),

            "ciphertext": encode_base64(
                self.ciphertext
            ),

            "signature": encode_base64(
                self.signature
            ),
        }

    def to_send_frame(self) -> dict[str, Any]:
        """
        Build the proposed Client-to-Server frame.

        Sender identity is supplied by the authenticated
        connection on the server.
        """

        data = self.to_dict()

        data.pop("type")
        data.pop("sender_id")
        data.pop("sender_device_id")

        return {
            "v": FRAME_VERSION,
            "type": self.header.type,
            "data": data,
        }

    @classmethod
    def from_dict(
        cls,
        data: Mapping[str, Any],
    ) -> SecureMessageEnvelope:
        """Parse a complete cryptographic envelope."""

        _validate_fields(
            data,
            HEADER_FIELDS | PAYLOAD_FIELDS,
        )

        header = AuthenticatedHeader.from_dict({
            field: data[field]
            for field in HEADER_FIELDS
        })

        return cls(
            header=header,

            nonce=_decode_field(
                data["nonce"],
                "nonce",
                max_chars=4 * ((NONCE_LENGTH + 2) // 3),
            ),

            ciphertext=_decode_field(
                data["ciphertext"],
                "ciphertext",
                max_chars=MAX_CIPHERTEXT_CHARS,
            ),

            signature=_decode_field(
                data["signature"],
                "signature",
                max_chars=4 * ((SIGNATURE_LENGTH + 2) // 3),
            ),
        )

    @classmethod
    def from_message_out(
        cls,
        data: Mapping[str, Any],
    ) -> SecureMessageEnvelope:
        """
        Extract the cryptographic envelope from
        a Server MessageOut.

        Server-generated metadata remains outside
        the authenticated envelope.
        """

        _validate_fields(
            data,
            HEADER_FIELDS | PAYLOAD_FIELDS,
            SERVER_METADATA_FIELDS,
        )

        protected_data = {
            field: data[field]
            for field in HEADER_FIELDS | PAYLOAD_FIELDS
        }

        return cls.from_dict(protected_data)

    @classmethod
    def from_receive_frame(
        cls,
        frame: Mapping[str, Any],
    ) -> SecureMessageEnvelope:
        """Parse a Server-to-Client WebSocket frame."""

        _validate_fields(
            frame,
            frozenset({"v", "type", "data"}),
        )

        if (
            type(frame["v"]) is not int
            or frame["v"] != FRAME_VERSION
        ):
            raise UnsupportedVersionError(
                "unsupported frame version"
            )

        if (
            type(frame["type"]) is not str
            or frame["type"] != MESSAGE_TYPE
        ):
            raise InvalidMessageTypeError(
                "unsupported frame type"
            )

        envelope = cls.from_message_out(
            frame["data"]
        )

        if envelope.header.type != frame["type"]:
            raise InvalidMessageTypeError(
                "frame and envelope types do not match"
            )

        return envelope