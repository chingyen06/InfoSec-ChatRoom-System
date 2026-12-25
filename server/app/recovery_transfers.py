import asyncio
import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import HTTPException, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app import devices
from app.config import Settings
from app.connections import ConnectionManager
from app.database import Database
from app.device_auth import utc_now
from app.frames import error_frame
from app.models import Device, RecoveryTransfer
from app.recovery_grants import MAX_LIFETIME_SECONDS, Delivery, RecoveryTerms, SignedGrant
from app.recovery_store import ACTIVE, ClosedTransfer, RecoveryTransferRepository

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class DeviceCaller:
    """已通過 WebSocket 裝置認證的呼叫者。"""

    user_id: uuid.UUID
    device_id: uuid.UUID


@dataclass(frozen=True)
class RecoveryPolicy:
    server_id: str
    max_active: int
    max_bytes: int

    @classmethod
    def from_settings(cls, settings: Settings) -> "RecoveryPolicy":
        return cls(settings.server_id, settings.recovery_max_active_transfers, settings.recovery_max_account_bytes)


def _forbidden() -> HTTPException:
    return HTTPException(status.HTTP_403_FORBIDDEN, "not authorized for this transfer")


def _gone() -> HTTPException:
    return HTTPException(status.HTTP_410_GONE, "transfer expired or revoked")


def _conflict() -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, "grant already used for different content")


def _invalid(detail: str = "invalid recovery delivery") -> HTTPException:
    return HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, detail)


class RecoveryTransferService:
    """授權的上傳、下載與取消；只保存簽署授權與密文，不接觸任何明文金鑰。"""

    def __init__(self, session: Session, policy: RecoveryPolicy, *, clock: Callable[[], datetime] = utc_now):
        self._session = session
        self._repository = RecoveryTransferRepository(session)
        self._policy = policy
        self._clock = clock

    def upload(self, caller: DeviceCaller, grant_id: uuid.UUID, delivery: Delivery) -> str:
        """回傳 grant 的 SHA-256 hex；相同內容重送為冪等。"""
        self._repository.lock_account(caller.user_id)
        existing = self._repository.find(grant_id)
        if existing is not None:
            return self._replay(existing, caller, delivery)
        try:
            grant = SignedGrant.parse(delivery.grant)
        except ValueError:
            raise _invalid() from None
        now = self._clock()
        self._authorize_terms(grant.terms, caller, grant_id, now)
        source, target = self._require_devices(grant.terms.source_device, grant.terms.target_device, caller.user_id)
        try:
            grant.verify(delivery, source, target)
        except ValueError:
            raise _invalid() from None
        if self._repository.is_cancelled(grant_id, (source.id, target.id)):
            raise _gone()
        self._require_capacity(caller.user_id, delivery.size, now)
        self._store(grant, delivery, caller, now)
        return grant.ref

    def download(self, caller: DeviceCaller, grant_id: uuid.UUID) -> Delivery:
        transfer = self._repository.find(grant_id, with_content=True)
        if transfer is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "transfer not found")
        if transfer.user_id != caller.user_id or transfer.target_device_id != caller.device_id:
            raise _forbidden()
        self._require_open(transfer)
        self._require_devices(transfer.source_device_id, transfer.target_device_id, caller.user_id)
        return Delivery(bytes(transfer.grant), bytes(transfer.packet), bytes(transfer.snapshot))

    def cancel(self, caller: DeviceCaller, grant_id: uuid.UUID) -> list[ClosedTransfer]:
        """重複取消為冪等；尚未上傳的授權先記錄取消，使之後的上傳失效。"""
        self._repository.lock_account(caller.user_id)
        transfer = self._repository.find(grant_id)
        now = self._clock()
        closed: list[ClosedTransfer] = []
        if transfer is None:
            self._repository.record_cancellation(grant_id, caller.device_id, now)
        elif transfer.user_id != caller.user_id or caller.device_id not in (
            transfer.source_device_id,
            transfer.target_device_id,
        ):
            raise _forbidden()
        else:
            closed = self._repository.cancel(grant_id, now)
        self._session.commit()
        return closed

    def _replay(self, transfer: RecoveryTransfer, caller: DeviceCaller, delivery: Delivery) -> str:
        if transfer.user_id != caller.user_id or transfer.source_device_id != caller.device_id:
            raise _forbidden()
        self._require_open(transfer)
        if transfer.content_digest != delivery.content_digest:
            raise _conflict()
        self._require_devices(transfer.source_device_id, transfer.target_device_id, caller.user_id)
        return transfer.grant_digest

    def _authorize_terms(self, terms: RecoveryTerms, caller: DeviceCaller, grant_id: uuid.UUID, now: datetime) -> None:
        if (
            terms.scope.account_id != caller.user_id
            or terms.source_device != caller.device_id
            or terms.server_id != self._policy.server_id
        ):
            raise _forbidden()
        if terms.grant_id != grant_id or terms.issued > now.timestamp():
            raise _invalid()
        if terms.expires <= now.timestamp():
            raise _gone()

    def _require_open(self, transfer: RecoveryTransfer) -> None:
        if transfer.status != ACTIVE or transfer.expires_at <= self._clock():
            raise _gone()

    def _require_devices(
        self, source_id: uuid.UUID, target_id: uuid.UUID, user_id: uuid.UUID
    ) -> tuple[Device, Device]:
        found = []
        for device_id in (source_id, target_id):
            device = self._session.get(Device, device_id, populate_existing=True)
            if device is None or device.user_id != user_id:
                raise _forbidden()
            if device.status != devices.ACTIVE:
                raise _gone()
            found.append(device)
        return found[0], found[1]

    def _require_capacity(self, user_id: uuid.UUID, size: int, now: datetime) -> None:
        count, used = self._repository.usage(user_id, now)
        if count >= self._policy.max_active or used + size > self._policy.max_bytes:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "account recovery storage quota exceeded")

    def _store(self, grant: SignedGrant, delivery: Delivery, caller: DeviceCaller, now: datetime) -> None:
        terms = grant.terms
        try:
            self._repository.add(
                RecoveryTransfer(
                    grant_id=terms.grant_id,
                    user_id=caller.user_id,
                    source_device_id=terms.source_device,
                    target_device_id=terms.target_device,
                    grant_digest=grant.ref,
                    content_digest=delivery.content_digest,
                    size=delivery.size,
                    status=ACTIVE,
                    grant=delivery.grant,
                    packet=delivery.packet,
                    snapshot=delivery.snapshot,
                    created_at=now,
                    expires_at=datetime.fromtimestamp(terms.expires, timezone.utc),
                )
            )
            self._session.commit()
        except IntegrityError:
            # 帳號鎖只序列化同帳號；其他帳號同時使用相同 grant ID 時由主鍵擋下。
            self._session.rollback()
            raise _conflict() from None


class RecoveryNotifier:
    """授權提前結束時通知雙方裝置；使用 `error` frame，`detail` 為 grant ID。"""

    def __init__(self, connections: ConnectionManager):
        self._connections = connections

    async def notify(self, transfers: list[ClosedTransfer]) -> None:
        for transfer in transfers:
            frame = error_frame(f"recovery_{transfer.status}", str(transfer.grant_id))
            for device_id in (transfer.source_device_id, transfer.target_device_id):
                await self._connections.send_to_user(transfer.user_id, frame, device_id)


class RecoveryCleaner:
    """定期清除過期授權的內容，並刪除超過保留期限的紀錄。"""

    def __init__(self, database: Database, *, interval: float, retention: int, clock=utc_now):
        self._database = database
        self._interval = interval
        self._retention = timedelta(seconds=max(retention, MAX_LIFETIME_SECONDS))
        self._clock = clock

    def run_once(self) -> None:
        with self._database.session_factory() as session:
            repository = RecoveryTransferRepository(session)
            now = self._clock()
            repository.expire(now)
            repository.purge(now, self._retention)
            session.commit()

    async def run(self) -> None:
        while True:
            try:
                await run_in_threadpool(self.run_once)
            except Exception as error:
                logger.error("recovery cleanup failed: %s", type(error).__name__)
            await asyncio.sleep(self._interval)
