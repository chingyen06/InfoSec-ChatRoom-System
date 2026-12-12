import uuid
from dataclasses import dataclass

from sqlalchemy import and_, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.models import Message, utcnow
from app.routing import RouteValidator, ServiceError
from app.schemas import PROTOCOL_VERSION, MessageSend

MESSAGE_TYPE = "message"


@dataclass(frozen=True)
class SaveResult:
    message: Message
    created: bool


class MessageService:
    def __init__(self, session: Session):
        self._session = session
        self._routes = RouteValidator(session)

    def save(self, sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, body: MessageSend) -> SaveResult:
        """儲存訊息；相同封包重送回傳既有紀錄（created=False），同 sequence 不同封包則拒絕。"""
        self._validate_route(sender_id, sender_device_id, body)
        message = Message(
            type=MESSAGE_TYPE,
            version=body.version,
            session_id=body.session_id,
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
            existing = self._find_same_slot(sender_device_id, body)
            if existing is None:
                raise
            if not self._same_packet(existing, sender_id, body):
                raise ServiceError("duplicate_sequence", "sequence already used with a different packet")
            return SaveResult(existing, created=False)
        self._session.refresh(message)
        return SaveResult(message, created=True)

    def mark_delivered(self, message_id: uuid.UUID) -> None:
        """記錄訊息已寫入收件端連線，之後的重送不再轉送。"""
        self._session.get(Message, message_id).delivered_at = utcnow()
        self._session.commit()

    def history(
        self,
        user_id: uuid.UUID,
        peer_id: uuid.UUID,
        device_id: uuid.UUID | None = None,
        message_type: str | None = None,
        session_id: uuid.UUID | None = None,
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
        if session_id is not None:
            query = query.where(Message.session_id == session_id)
        query = query.order_by(Message.created_at.desc()).limit(limit)
        return list(reversed(self._session.scalars(query).all()))

    def _validate_route(self, sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, body: MessageSend) -> None:
        self._routes.require_recipient(body.recipient_id)
        if body.version < PROTOCOL_VERSION:
            self._reject_plaintext_downgrade(sender_id, sender_device_id, body.recipient_id)
            return
        self._routes.require_sender_device(sender_id, sender_device_id)
        self._routes.require_recipient_device(body.recipient_id, body.recipient_device_id)

    def _reject_plaintext_downgrade(
        self, sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, recipient_id: uuid.UUID
    ) -> None:
        """已註冊裝置的使用者之間只能使用端對端加密，明文僅保留給尚未註冊裝置的 Phase 1 帳號。"""
        if (
            sender_device_id is not None
            or self._routes.has_active_device(sender_id)
            or self._routes.has_active_device(recipient_id)
        ):
            raise ServiceError("downgrade_rejected", "plaintext messages are not allowed between encrypted devices")

    def _find_same_slot(self, sender_device_id: uuid.UUID | None, body: MessageSend) -> Message | None:
        if sender_device_id is None or body.session_id is None or body.sequence is None:
            return None
        return self._session.scalar(
            select(Message).where(
                Message.sender_device_id == sender_device_id,
                Message.recipient_device_id == body.recipient_device_id,
                Message.session_id == body.session_id,
                Message.sequence == body.sequence,
            )
        )

    @staticmethod
    def _same_packet(existing: Message, sender_id: uuid.UUID, body: MessageSend) -> bool:
        return (
            existing.type == MESSAGE_TYPE
            and existing.version == body.version
            and existing.sender_id == sender_id
            and existing.recipient_id == body.recipient_id
            and existing.ciphertext == body.ciphertext
            and existing.nonce == body.nonce
            and existing.signature == body.signature
        )
