import base64
import binascii
import json
import uuid
from typing import Annotated, Any

from pydantic import BeforeValidator, Strict

MAX_FRAME_CHARS = 131072

StrictInt = Annotated[int, Strict()]
StrictStr = Annotated[str, Strict()]


def decode_base64(value: str, field: str) -> bytes:
    """只接受標準且正規化的 Base64（重新編碼必須與原字串相同）。"""
    if type(value) is not str:
        raise ValueError(f"{field} must be Base64 text")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{field} must be standard Base64") from None
    if base64.b64encode(decoded).decode() != value:
        raise ValueError(f"{field} must be canonical Base64")
    return decoded


def check_base64_length(value: str, field: str, expected: int) -> str:
    if len(decode_base64(value, field)) != expected:
        raise ValueError(f"{field} must decode to {expected} bytes")
    return value


def parse_canonical_uuid(value: Any) -> uuid.UUID:
    if isinstance(value, uuid.UUID):
        return value
    if type(value) is not str:
        raise ValueError("must be a UUID string")
    parsed = uuid.UUID(value)
    if str(parsed) != value:
        raise ValueError("must use canonical UUID format")
    return parsed


def parse_uuid_v4(value: Any) -> uuid.UUID:
    parsed = parse_canonical_uuid(value)
    if parsed.version != 4 or parsed.variant != uuid.RFC_4122:
        raise ValueError("must be a UUIDv4")
    return parsed


CanonicalUUID = Annotated[uuid.UUID, BeforeValidator(parse_canonical_uuid)]
UUIDv4 = Annotated[uuid.UUID, BeforeValidator(parse_uuid_v4)]


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def _reject_float(value: str) -> float:
    raise ValueError("floating-point numbers are not allowed")


def _reject_constant(value: str) -> float:
    raise ValueError(f"{value} is not allowed")


def strict_json_loads(raw: str, max_chars: int = MAX_FRAME_CHARS) -> Any:
    """拒絕重複 key、浮點數、NaN/Infinity 與過大的 frame。"""
    if len(raw) > max_chars:
        raise ValueError("frame too large")
    return json.loads(
        raw,
        object_pairs_hook=_reject_duplicate_keys,
        parse_float=_reject_float,
        parse_constant=_reject_constant,
    )
