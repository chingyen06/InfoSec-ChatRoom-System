import uuid
from datetime import datetime, timedelta, timezone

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


class TokenService:
    ALGORITHM = "HS256"

    def __init__(self, secret: str, expire_minutes: int):
        self._secret = secret
        self._expire = timedelta(minutes=expire_minutes)

    def create(self, user_id: uuid.UUID) -> str:
        """`jti` 讓每次登入的 token 都不同，Server 才能以 token 區分裝置連線。"""
        payload = {"sub": str(user_id), "exp": datetime.now(timezone.utc) + self._expire, "jti": uuid.uuid4().hex}
        return jwt.encode(payload, self._secret, algorithm=self.ALGORITHM)

    def decode(self, token: str) -> uuid.UUID | None:
        try:
            payload = jwt.decode(token, self._secret, algorithms=[self.ALGORITHM])
            return uuid.UUID(payload["sub"])
        except (jwt.PyJWTError, KeyError, ValueError):
            return None
