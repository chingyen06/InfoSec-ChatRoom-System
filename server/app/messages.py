import uuid

from sqlalchemy import and_, or_, select
from sqlalchemy.orm import Session

from app.models import Message, User
from app.schemas import MessageSend


class MessageService:
    def __init__(self, session: Session):
        self._session = session

    def recipient_exists(self, user_id: uuid.UUID) -> bool:
        return self._session.get(User, user_id) is not None

    def save(self, sender_id: uuid.UUID, body: MessageSend) -> Message:
        message = Message(
            sender_id=sender_id,
            recipient_id=body.recipient_id,
            ciphertext=body.ciphertext,
            nonce=body.nonce,
        )
        self._session.add(message)
        self._session.commit()
        self._session.refresh(message)
        return message

    def history(self, user_id: uuid.UUID, peer_id: uuid.UUID, limit: int = 100) -> list[Message]:
        in_conversation = or_(
            and_(Message.sender_id == user_id, Message.recipient_id == peer_id),
            and_(Message.sender_id == peer_id, Message.recipient_id == user_id),
        )
        query = select(Message).where(in_conversation).order_by(Message.created_at.desc()).limit(limit)
        return list(reversed(self._session.scalars(query).all()))
