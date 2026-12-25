import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from sqlalchemy import delete, func, or_, select, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.orm import Session, undefer_group

from app.models import RecoveryCancellation, RecoveryTransfer, User

ACTIVE = "active"
CANCELLED = "cancelled"
REVOKED = "revoked"
EXPIRED = "expired"


@dataclass(frozen=True)
class ClosedTransfer:
    """授權提前結束時要通知的雙方裝置。"""

    grant_id: uuid.UUID
    user_id: uuid.UUID
    source_device_id: uuid.UUID
    target_device_id: uuid.UUID
    status: str


class RecoveryTransferRepository:
    """recovery_transfers 的存取；不提交交易，由呼叫端決定交易範圍。

    結束的授權只清除內容、保留紀錄，避免同一 grant 被重新上傳。
    """

    def __init__(self, session: Session):
        self._session = session

    def lock_account(self, user_id: uuid.UUID) -> None:
        """序列化同帳號的上傳、取消與裝置撤銷；鎖在交易結束時釋放。"""
        self._session.execute(select(User.id).where(User.id == user_id).with_for_update(key_share=True))

    def find(self, grant_id: uuid.UUID, *, with_content: bool = False) -> RecoveryTransfer | None:
        query = select(RecoveryTransfer).where(RecoveryTransfer.grant_id == grant_id)
        if with_content:
            query = query.options(undefer_group("content"))
        return self._session.scalar(query.execution_options(populate_existing=True))

    def add(self, transfer: RecoveryTransfer) -> None:
        self._session.add(transfer)
        self._session.flush()

    def usage(self, user_id: uuid.UUID, now: datetime) -> tuple[int, int]:
        """帳號目前有效授權的數量與總位元組數。"""
        count, size = self._session.execute(
            select(func.count(), func.coalesce(func.sum(RecoveryTransfer.size), 0)).where(
                RecoveryTransfer.user_id == user_id,
                RecoveryTransfer.status == ACTIVE,
                RecoveryTransfer.expires_at > now,
            )
        ).one()
        return count, int(size)

    def cancel(self, grant_id: uuid.UUID, now: datetime) -> list[ClosedTransfer]:
        return self._close(CANCELLED, now, RecoveryTransfer.grant_id == grant_id, RecoveryTransfer.expires_at > now)

    def revoke_device(self, device_id: uuid.UUID, now: datetime) -> list[ClosedTransfer]:
        return self._close(
            REVOKED,
            now,
            or_(RecoveryTransfer.source_device_id == device_id, RecoveryTransfer.target_device_id == device_id),
            RecoveryTransfer.expires_at > now,
        )

    def expire(self, now: datetime) -> list[ClosedTransfer]:
        return self._close(EXPIRED, now, RecoveryTransfer.expires_at <= now)

    def record_cancellation(self, grant_id: uuid.UUID, device_id: uuid.UUID, now: datetime) -> None:
        """記錄上傳前的取消，之後的上傳會被拒絕。"""
        self._session.execute(
            insert(RecoveryCancellation)
            .values(grant_id=grant_id, device_id=device_id, created_at=now)
            .on_conflict_do_nothing()
        )

    def is_cancelled(self, grant_id: uuid.UUID, device_ids: tuple[uuid.UUID, ...]) -> bool:
        query = select(RecoveryCancellation.grant_id).where(
            RecoveryCancellation.grant_id == grant_id, RecoveryCancellation.device_id.in_(device_ids)
        )
        return self._session.scalar(query.limit(1)) is not None

    def purge(self, now: datetime, retention: timedelta) -> int:
        """刪除超過保留期限的紀錄；保留期限不得短於授權的最長有效期。"""
        cutoff = now - retention
        transfers = self._session.execute(
            delete(RecoveryTransfer).where(RecoveryTransfer.status != ACTIVE, RecoveryTransfer.expires_at <= cutoff)
        )
        cancellations = self._session.execute(
            delete(RecoveryCancellation).where(RecoveryCancellation.created_at <= cutoff)
        )
        return transfers.rowcount + cancellations.rowcount

    def _close(self, status: str, now: datetime, *conditions) -> list[ClosedTransfer]:
        rows = self._session.execute(
            update(RecoveryTransfer)
            .where(RecoveryTransfer.status == ACTIVE, *conditions)
            .values(status=status, closed_at=now, grant=None, packet=None, snapshot=None)
            .returning(
                RecoveryTransfer.grant_id,
                RecoveryTransfer.user_id,
                RecoveryTransfer.source_device_id,
                RecoveryTransfer.target_device_id,
                RecoveryTransfer.status,
            )
            .execution_options(synchronize_session=False)
        )
        return [ClosedTransfer(*row) for row in rows]
