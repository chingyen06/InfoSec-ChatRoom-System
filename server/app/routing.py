import uuid

from sqlalchemy import exists, select
from sqlalchemy.orm import Session

from app.devices import ACTIVE
from app.models import Device, User


class ServiceError(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


class RouteValidator:
    """檢查傳送者與收件人的使用者、裝置是否存在且有效。"""

    def __init__(self, session: Session):
        self._session = session

    def require_recipient(self, recipient_id: uuid.UUID) -> None:
        if self._session.get(User, recipient_id) is None:
            raise ServiceError("recipient_not_found", "recipient not found")

    def require_sender_device(self, sender_id: uuid.UUID, sender_device_id: uuid.UUID | None) -> None:
        if sender_device_id is None:
            raise ServiceError("device_required", "connect with device_id to send encrypted frames")
        self._require_active(sender_device_id, sender_id, "sender")

    def require_recipient_device(self, recipient_id: uuid.UUID, recipient_device_id: uuid.UUID) -> None:
        self._require_active(recipient_device_id, recipient_id, "recipient")

    def has_active_device(self, user_id: uuid.UUID) -> bool:
        return bool(
            self._session.scalar(select(exists().where(Device.user_id == user_id, Device.status == ACTIVE)))
        )

    def _require_active(self, device_id: uuid.UUID, user_id: uuid.UUID, role: str) -> None:
        device = self._session.get(Device, device_id)
        if not device or device.user_id != user_id:
            raise ServiceError("device_not_found", f"{role} device not found")
        if device.status != ACTIVE:
            raise ServiceError("device_revoked", f"{role} device revoked")
