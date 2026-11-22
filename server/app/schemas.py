import uuid
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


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


class MessageSend(BaseModel):
    recipient_id: uuid.UUID
    ciphertext: str = Field(description="密文（Phase 1 暫為明文），Server 不解讀")
    nonce: str | None = Field(default=None, description="Base64 nonce，Phase 2 起使用")


class MessageOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: uuid.UUID
    sender_id: uuid.UUID
    recipient_id: uuid.UUID
    ciphertext: str
    nonce: str | None
    created_at: datetime
