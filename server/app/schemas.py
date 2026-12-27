import uuid
from datetime import datetime
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.validation import (
    CanonicalUUID,
    StrictInt,
    StrictStr,
    UUIDv4,
    check_base64_length,
    decode_base64,
)

PUBLIC_KEY_BYTES = 32
NONCE_BYTES = 12
SIGNATURE_BYTES = 64
GCM_TAG_BYTES = 16
HASH_BYTES = 32
CONFIRMATION_PROOF_BYTES = 32
MAX_SEQUENCE = 2**64 - 1
MAX_CIPHERTEXT_CHARS = 65536
FRAME_VERSION = 1
PROTOCOL_VERSION = 2


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int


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


class RecoveryDelivery(BaseModel):
    """Member 3 `Delivery`；欄位皆為標準 Base64，Server 只驗證簽章與摘要，不解密。"""

    grant: str = Field(description="雙方簽署的授權，解碼後最多 16 KiB")
    packet: str = Field(description="HPKE 加密金鑰封裝，解碼後最多 16 KiB")
    snapshot: str = Field(description="加密備份，解碼後最多 10 MiB")


class RecoveryReceipt(BaseModel):
    ref: str = Field(description="grant 原始 bytes 的 SHA-256 hex")


class MessageSend(BaseModel):
    """`message` frame 的 data；傳送者身分由連線提供，不接受 sender 欄位。"""

    model_config = ConfigDict(extra="forbid")

    version: StrictInt = Field(default=1, ge=1, le=PROTOCOL_VERSION, description="2：端對端加密信封；1（明文）已停用，回 `downgrade_rejected`")
    session_id: UUIDv4 | None = Field(default=None, description="version 2 必填，正規格式的 UUIDv4")
    recipient_id: CanonicalUUID
    recipient_device_id: CanonicalUUID | None = None
    ciphertext: StrictStr = Field(max_length=MAX_CIPHERTEXT_CHARS, description="不透明字串，Server 不解讀")
    nonce: StrictStr | None = Field(default=None, description="12 bytes 的 Base64")
    sequence: StrictInt | None = Field(default=None, ge=1, le=MAX_SEQUENCE)
    signature: StrictStr | None = Field(default=None, description="64 bytes 的 Base64")

    @model_validator(mode="after")
    def _check_envelope(self) -> "MessageSend":
        if self.version < PROTOCOL_VERSION:
            for field in ("session_id", "recipient_device_id", "sequence", "signature"):
                if getattr(self, field) is not None:
                    raise ValueError(f"{field} is only allowed in version {PROTOCOL_VERSION}")
            return self
        for field in ("session_id", "recipient_device_id", "sequence", "nonce", "signature"):
            if getattr(self, field) is None:
                raise ValueError(f"{field} is required for version {PROTOCOL_VERSION}")
        check_base64_length(self.nonce, "nonce", NONCE_BYTES)
        check_base64_length(self.signature, "signature", SIGNATURE_BYTES)
        if len(decode_base64(self.ciphertext, "ciphertext")) < GCM_TAG_BYTES:
            raise ValueError("ciphertext must include the 16-byte GCM tag")
        return self


class MessageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    type: str
    version: int
    session_id: uuid.UUID | None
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


class HandshakePayload(BaseModel):
    """Member 3 `HandshakeMessage.to_dict()` 的 Init / Response。"""

    model_config = ConfigDict(extra="forbid")

    version: StrictInt = Field(ge=PROTOCOL_VERSION, le=PROTOCOL_VERSION)
    type: Literal["init", "response"]
    session_id: UUIDv4
    initiator_user_id: CanonicalUUID
    initiator_device_id: CanonicalUUID
    responder_user_id: CanonicalUUID
    responder_device_id: CanonicalUUID
    ephemeral_public_key: StrictStr
    init_hash: StrictStr | None
    signature: StrictStr

    @model_validator(mode="after")
    def _check_fields(self) -> "HandshakePayload":
        check_base64_length(self.ephemeral_public_key, "ephemeral_public_key", PUBLIC_KEY_BYTES)
        check_base64_length(self.signature, "signature", SIGNATURE_BYTES)
        if self.type == "init":
            if self.init_hash is not None:
                raise ValueError("init must not contain init_hash")
        elif self.init_hash is None:
            raise ValueError("response requires init_hash")
        else:
            check_base64_length(self.init_hash, "init_hash", HASH_BYTES)
        if self.initiator_device_id == self.responder_device_id:
            raise ValueError("initiator and responder devices must differ")
        return self


class ConfirmationPayload(BaseModel):
    """Member 3 `ConfirmationMessage.to_dict()`。"""

    model_config = ConfigDict(extra="forbid")

    version: StrictInt = Field(ge=PROTOCOL_VERSION, le=PROTOCOL_VERSION)
    type: Literal["confirmation"]
    session_id: UUIDv4
    role: Literal["initiator", "responder"]
    transcript_hash: StrictStr
    proof: StrictStr

    @model_validator(mode="after")
    def _check_fields(self) -> "ConfirmationPayload":
        check_base64_length(self.transcript_hash, "transcript_hash", HASH_BYTES)
        check_base64_length(self.proof, "proof", CONFIRMATION_PROOF_BYTES)
        return self


KeyExchangePayload = Annotated[HandshakePayload | ConfirmationPayload, Field(discriminator="type")]


class KeyExchangeSend(BaseModel):
    """`key_exchange` frame 的 data；只做裝置定向轉送，不寫入訊息歷史。"""

    model_config = ConfigDict(extra="forbid")

    recipient_id: CanonicalUUID
    recipient_device_id: CanonicalUUID
    payload: KeyExchangePayload


class WsFrame(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: StrictInt = Field(ge=FRAME_VERSION, le=FRAME_VERSION)
    type: Literal["message", "key_exchange"]
    data: dict


class AuthProofData(BaseModel):
    """`auth_proof` frame 的 data；綁定欄位一律由 Server 端紀錄決定，Client 只回傳 challenge_id 與簽章。"""

    model_config = ConfigDict(extra="forbid")

    challenge_id: UUIDv4
    signature: StrictStr = Field(description="Ed25519 簽章，64 bytes 的標準 Base64")

    @model_validator(mode="after")
    def _check_signature(self) -> "AuthProofData":
        check_base64_length(self.signature, "signature", SIGNATURE_BYTES)
        return self


class AuthProofFrame(BaseModel):
    model_config = ConfigDict(extra="forbid")

    v: StrictInt = Field(ge=FRAME_VERSION, le=FRAME_VERSION)
    type: Literal["auth_proof"]
    data: AuthProofData
