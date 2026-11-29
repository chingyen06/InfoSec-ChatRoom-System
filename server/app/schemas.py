import base64
import binascii
import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PUBLIC_KEY_BYTES = 32
NONCE_BYTES = 12
SIGNATURE_BYTES = 64
GCM_TAG_BYTES = 16
MAX_SEQUENCE = 2**64 - 1
MAX_CIPHERTEXT_CHARS = 65536


def decode_base64(value: str, field: str) -> bytes:
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise ValueError(f"{field} must be standard Base64")


def check_base64_length(value: str, field: str, expected: int) -> str:
    if len(decode_base64(value, field)) != expected:
        raise ValueError(f"{field} must decode to {expected} bytes")
    return value


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    username: str


class DeviceRegister(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    x25519_public_key: str = Field(description="X25519 公鑰，32 bytes 的標準 Base64")
    ed25519_public_key: str = Field(description="Ed25519 公鑰，32 bytes 的標準 Base64")

    @field_validator("x25519_public_key", "ed25519_public_key")
    @classmethod
    def _public_key(cls, value: str, info) -> str:
        return check_base64_length(value, info.field_name, PUBLIC_KEY_BYTES)


class DevicePublicOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    user_id: uuid.UUID
    name: str
    x25519_public_key: str
    ed25519_public_key: str


class DeviceOut(DevicePublicOut):
    status: str
    created_at: datetime
    revoked_at: datetime | None
    last_seen_at: datetime | None


class MessageSend(BaseModel):
    type: Literal["message", "key_exchange"] = "message"
    version: int = Field(default=1, ge=1, le=2, description="1：Phase 1 明文，2：端對端加密信封")
    recipient_id: uuid.UUID
    recipient_device_id: uuid.UUID | None = None
    ciphertext: str = Field(max_length=MAX_CIPHERTEXT_CHARS, description="不透明字串，Server 不解讀")
    nonce: str | None = Field(default=None, description="12 bytes 的 Base64")
    sequence: int | None = Field(default=None, ge=1, le=MAX_SEQUENCE)
    signature: str | None = Field(default=None, description="64 bytes 的 Base64")

    @model_validator(mode="after")
    def _check_envelope(self) -> "MessageSend":
        if self.nonce is not None:
            check_base64_length(self.nonce, "nonce", NONCE_BYTES)
        if self.signature is not None:
            check_base64_length(self.signature, "signature", SIGNATURE_BYTES)
        if self.type == "key_exchange" and self.version < 2:
            raise ValueError("key_exchange requires version 2")
        if self.version < 2:
            return self
        for field in ("recipient_device_id", "sequence", "signature"):
            if getattr(self, field) is None:
                raise ValueError(f"{field} is required for version 2")
        if self.type == "message":
            if self.nonce is None:
                raise ValueError("nonce is required for version 2 messages")
            if len(decode_base64(self.ciphertext, "ciphertext")) < GCM_TAG_BYTES:
                raise ValueError("ciphertext must include the 16-byte GCM tag")
        return self


class MessageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    type: str
    version: int
    sender_id: uuid.UUID
    recipient_id: uuid.UUID
    sender_device_id: uuid.UUID | None
    recipient_device_id: uuid.UUID | None
    ciphertext: str
    nonce: str | None
    sequence: int | None
    signature: str | None
    created_at: datetime

    @field_validator("sequence", mode="before")
    @classmethod
    def _sequence_to_int(cls, value):
        return None if value is None else int(value)


class WsFrame(BaseModel):
    v: Literal[1] = 1
    type: Literal["message", "key_exchange"]
    data: dict
