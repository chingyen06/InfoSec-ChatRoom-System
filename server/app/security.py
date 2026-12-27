import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

import jwt
from argon2 import PasswordHasher as Argon2Hasher
from argon2.exceptions import VerificationError


class PasswordHasher:
    def __init__(self):
        self._hasher = Argon2Hasher()

    def hash(self, password: str) -> str:
        return self._hasher.hash(password)

    def verify(self, password: str, password_hash: str) -> bool:
        try:
            return self._hasher.verify(password_hash, password)
        except VerificationError:
            return False


@dataclass(frozen=True)
class TokenClaims:
    user_id: uuid.UUID
    session_id: uuid.UUID


class TokenService:
    ALGORITHM = "HS256"

    def __init__(self, secret: str, expire_minutes: int):
        self._secret = secret
        self.lifetime = timedelta(minutes=expire_minutes)

    def create(self, claims: TokenClaims, expires_at: datetime) -> str:
        payload = {"sub": str(claims.user_id), "exp": expires_at, "jti": claims.session_id.hex}
        return jwt.encode(payload, self._secret, algorithm=self.ALGORITHM)

    def decode(self, token: str) -> TokenClaims | None:
        """只驗證簽章與期限；登入是否仍有效由 `LoginSessionService` 判斷。"""
        try:
            payload = jwt.decode(token, self._secret, algorithms=[self.ALGORITHM])
            return TokenClaims(uuid.UUID(payload["sub"]), uuid.UUID(payload["jti"]))
        except (jwt.PyJWTError, KeyError, ValueError, AttributeError):
            return None
