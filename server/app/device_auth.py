import base64
import json
import secrets
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from sqlalchemy import delete, update
from sqlalchemy.orm import Session

from app.devices import ACTIVE
from app.models import Device, DeviceChallenge
from app.validation import decode_base64

CHALLENGE_BYTES = 32
PUBLIC_KEY_BYTES = 32
SIGNATURE_BYTES = 64
AUTH_VERSION = 2
AUTH_PURPOSE = "device_auth"
# Domain Separation：與訊息簽章（.../message/signature）、握手簽章使用不同標籤，避免跨用途重用簽章。
SIGNATURE_DOMAIN = b"InfoSec-ChatRoom/v2/device-auth/signature\x00"


def canonical_json_bytes(data: dict) -> bytes:
    """排序 key、無多餘空白、ASCII 轉義、禁止 NaN；與 client/protocol/canonical.py 的規則一致。"""
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def build_signing_input(frame_data: dict) -> bytes:
    """Client 簽署的位元組：SIGNATURE_DOMAIN || canonical JSON（`auth_challenge` frame 的 data）。"""
    return SIGNATURE_DOMAIN + canonical_json_bytes(frame_data)


class AuthError(Exception):
    """裝置認證失敗；`code` 為回給 Client 的錯誤碼，`close_code` 為隨後使用的 WebSocket close code。"""

    def __init__(self, code: str, detail: str, close_code: int = 4401):
        super().__init__(detail)
        self.code = code
        self.detail = detail
        self.close_code = close_code


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class IssuedChallenge:
    id: uuid.UUID
    server_id: str
    user_id: uuid.UUID
    device_id: uuid.UUID
    connection_id: uuid.UUID
    challenge: bytes
    issued_at: datetime
    expires_at: datetime

    def to_frame_data(self) -> dict:
        """`auth_challenge` frame 的 data；Client 簽署的內容即為此物件的 canonical JSON。"""
        return {
            "version": AUTH_VERSION,
            "purpose": AUTH_PURPOSE,
            "server_id": self.server_id,
            "account_id": str(self.user_id),
            "device_id": str(self.device_id),
            "connection_id": str(self.connection_id),
            "challenge_id": str(self.id),
            "challenge": base64.b64encode(self.challenge).decode(),
            "issued_at": int(self.issued_at.timestamp()),
            "expires_at": int(self.expires_at.timestamp()),
        }

    def signing_input(self) -> bytes:
        return build_signing_input(self.to_frame_data())


class ChallengeService:
    """Challenge 的發放、一次性消耗與過期清理；狀態存在資料庫，消耗以單一 UPDATE 達成原子性。"""

    def __init__(
        self,
        session: Session,
        *,
        server_id: str,
        ttl_seconds: int,
        clock: Callable[[], datetime] = utc_now,
    ):
        self._session = session
        self._server_id = server_id
        self._ttl = timedelta(seconds=ttl_seconds)
        self._clock = clock

    def issue(self, user_id: uuid.UUID, device_id: uuid.UUID, connection_id: uuid.UUID) -> IssuedChallenge:
        # populate_existing：撤銷發生在其他交易，不可使用 session 快取的舊狀態。
        device = self._session.get(Device, device_id, populate_existing=True)
        if not device or device.user_id != user_id:
            raise AuthError("auth_failed", "device not found")
        if device.status != ACTIVE:
            raise AuthError("device_revoked", "device revoked", close_code=4403)
        self.purge_expired()
        # 時間以整秒保存，讓簽署內容中的整數時間戳與資料庫完全一致。
        issued_at = self._clock().replace(microsecond=0)
        record = DeviceChallenge(
            server_id=self._server_id,
            user_id=user_id,
            device_id=device_id,
            connection_id=connection_id,
            challenge=secrets.token_bytes(CHALLENGE_BYTES),
            issued_at=issued_at,
            expires_at=issued_at + self._ttl,
        )
        self._session.add(record)
        self._session.commit()
        return self._to_issued(record)

    def consume(
        self, challenge_id: uuid.UUID, user_id: uuid.UUID, device_id: uuid.UUID, connection_id: uuid.UUID
    ) -> IssuedChallenge:
        """以單一 UPDATE 原子地把未使用、未過期且綁定相符的 Challenge 標為已使用；只有一個呼叫者會成功。"""
        now = self._clock()
        row = self._session.execute(
            update(DeviceChallenge)
            .where(
                DeviceChallenge.id == challenge_id,
                DeviceChallenge.user_id == user_id,
                DeviceChallenge.device_id == device_id,
                DeviceChallenge.connection_id == connection_id,
                DeviceChallenge.used_at.is_(None),
                DeviceChallenge.expires_at > now,
            )
            .values(used_at=now)
            .returning(DeviceChallenge)
        ).scalar_one_or_none()
        if row is not None:
            issued = self._to_issued(row)
            self._session.commit()
            return issued
        self._session.rollback()
        raise self._reject_reason(challenge_id, user_id, device_id, connection_id, now)

    def verify_proof(
        self,
        challenge_id: uuid.UUID,
        user_id: uuid.UUID,
        device_id: uuid.UUID,
        connection_id: uuid.UUID,
        signature: str,
    ) -> Device:
        """以裝置已登記的 Ed25519 公鑰驗證 Proof。

        Challenge 先被原子消耗再驗簽，所以簽章錯誤也會使該 Challenge 失效（不可重試猜測）。
        簽署內容由資料庫中的紀錄重建，Client 無法自行指定綁定欄位。
        """
        device = self._session.get(Device, device_id, populate_existing=True)
        if not device or device.user_id != user_id:
            raise AuthError("auth_failed", "authentication failed")
        if device.status != ACTIVE:
            raise AuthError("device_revoked", "device revoked", close_code=4403)
        issued = self.consume(challenge_id, user_id, device_id, connection_id)
        try:
            signature_bytes = decode_base64(signature, "signature")
            public_key = decode_base64(device.ed25519_public_key, "ed25519_public_key")
            if len(signature_bytes) != SIGNATURE_BYTES or len(public_key) != PUBLIC_KEY_BYTES:
                raise ValueError("invalid length")
            Ed25519PublicKey.from_public_bytes(public_key).verify(signature_bytes, issued.signing_input())
        except (InvalidSignature, ValueError):
            raise AuthError("auth_failed", "authentication failed") from None
        return device

    def invalidate_device(self, device_id: uuid.UUID) -> int:
        """裝置撤銷時使尚未使用的 Challenge 失效。"""
        result = self._session.execute(
            update(DeviceChallenge)
            .where(DeviceChallenge.device_id == device_id, DeviceChallenge.used_at.is_(None))
            .values(used_at=self._clock())
        )
        self._session.commit()
        return result.rowcount

    def purge_expired(self) -> int:
        result = self._session.execute(delete(DeviceChallenge).where(DeviceChallenge.expires_at <= self._clock()))
        self._session.commit()
        return result.rowcount

    def _reject_reason(
        self, challenge_id: uuid.UUID, user_id: uuid.UUID, device_id: uuid.UUID, connection_id: uuid.UUID, now: datetime
    ) -> AuthError:
        record = self._session.get(DeviceChallenge, challenge_id, populate_existing=True)
        bound = (
            record is not None
            and record.user_id == user_id
            and record.device_id == device_id
            and record.connection_id == connection_id
        )
        if bound and record.used_at is None and record.expires_at <= now:
            return AuthError("challenge_expired", "challenge expired")
        return AuthError("auth_failed", "authentication failed")

    @staticmethod
    def _to_issued(record: DeviceChallenge) -> IssuedChallenge:
        return IssuedChallenge(
            id=record.id,
            server_id=record.server_id,
            user_id=record.user_id,
            device_id=record.device_id,
            connection_id=record.connection_id,
            challenge=bytes(record.challenge),
            issued_at=record.issued_at,
            expires_at=record.expires_at,
        )
