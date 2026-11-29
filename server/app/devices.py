import uuid
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import database
from app.models import Device, User
from app.schemas import DeviceRegister

ACTIVE = "active"
REVOKED = "revoked"


class DeviceService:
    def __init__(self, session: Session):
        self._session = session

    def register(self, user: User, body: DeviceRegister) -> Device:
        duplicate = self._session.scalar(
            select(Device).where(
                Device.user_id == user.id,
                Device.ed25519_public_key == body.ed25519_public_key,
            )
        )
        if duplicate:
            raise HTTPException(status.HTTP_409_CONFLICT, "device already registered")
        device = Device(
            user_id=user.id,
            name=body.name,
            x25519_public_key=body.x25519_public_key,
            ed25519_public_key=body.ed25519_public_key,
        )
        self._session.add(device)
        self._session.commit()
        self._session.refresh(device)
        return device

    def list_for_user(self, user_id: uuid.UUID, active_only: bool = False) -> list[Device]:
        query = select(Device).where(Device.user_id == user_id).order_by(Device.created_at)
        if active_only:
            query = query.where(Device.status == ACTIVE)
        return list(self._session.scalars(query).all())

    def get(self, device_id: uuid.UUID) -> Device | None:
        return self._session.get(Device, device_id)

    def get_active_of_user(self, device_id: uuid.UUID, user_id: uuid.UUID) -> Device | None:
        device = self.get(device_id)
        if device and device.user_id == user_id and device.status == ACTIVE:
            return device
        return None

    def touch(self, device: Device) -> None:
        device.last_seen_at = datetime.now(timezone.utc)
        self._session.commit()

    def revoke(self, user: User, device_id: uuid.UUID) -> Device:
        device = self.get(device_id)
        if not device:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "device not found")
        if device.user_id != user.id:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "not your device")
        if device.status != REVOKED:
            device.status = REVOKED
            device.revoked_at = datetime.now(timezone.utc)
            self._session.commit()
            self._session.refresh(device)
        return device


def get_device_service(session: Session = Depends(database.get_session)) -> DeviceService:
    return DeviceService(session)
