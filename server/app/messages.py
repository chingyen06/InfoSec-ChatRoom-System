import uuid

from sqlalchemy import and_, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.devices import ACTIVE
from app.models import Device, Message, User
from app.schemas import MessageSend


class MessageError(Exception):
    def __init__(self, code: str, detail: str):
        super().__init__(detail)
        self.code = code
        self.detail = detail


class MessageService:
    def __init__(self, session: Session):
        self._session = session

    def save(self, sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, body: MessageSend) -> Message:
        self._validate_route(sender_id, sender_device_id, body)
        message = Message(
            type=body.type,
            version=body.version,
            sender_id=sender_id,
            recipient_id=body.recipient_id,
            sender_device_id=sender_device_id,
            recipient_device_id=body.recipient_device_id,
            ciphertext=body.ciphertext,
            nonce=body.nonce,
            sequence=body.sequence,
            signature=body.signature,
        )
        self._session.add(message)
        try:
            self._session.commit()
        except IntegrityError:
            self._session.rollback()
            raise MessageError("duplicate_sequence", "sequence already used for this device pair")
        self._session.refresh(message)
        return message

    def history(
        self,
        user_id: uuid.UUID,
        peer_id: uuid.UUID,
        device_id: uuid.UUID | None = None,
        message_type: str | None = None,
        limit: int = 100,
    ) -> list[Message]:
        in_conversation = or_(
            and_(Message.sender_id == user_id, Message.recipient_id == peer_id),
            and_(Message.sender_id == peer_id, Message.recipient_id == user_id),
        )
        query = select(Message).where(in_conversation)
        if device_id is not None:
            query = query.where(or_(Message.sender_device_id == device_id, Message.recipient_device_id == device_id))
        if message_type is not None:
            query = query.where(Message.type == message_type)
        query = query.order_by(Message.created_at.desc()).limit(limit)
        return list(reversed(self._session.scalars(query).all()))

    def _validate_route(self, sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, body: MessageSend) -> None:
        if self._session.get(User, body.recipient_id) is None:
            raise MessageError("recipient_not_found", "recipient not found")
        if body.version >= 2 and sender_device_id is None:
            raise MessageError("device_required", "connect with device_id to send version 2 messages")
        if sender_device_id is not None:
            sender_device = self._session.get(Device, sender_device_id)
            if not sender_device or sender_device.user_id != sender_id:
                raise MessageError("device_not_found", "sender device not found")
            if sender_device.status != ACTIVE:
                raise MessageError("device_revoked", "sender device revoked")
        if body.recipient_device_id is not None:
            recipient_device = self._session.get(Device, body.recipient_device_id)
            if not recipient_device or recipient_device.user_id != body.recipient_id:
                raise MessageError("device_not_found", "recipient device not found")
            if recipient_device.status != ACTIVE:
                raise MessageError("device_revoked", "recipient device revoked")
