import uuid

from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.auth import get_current_user, token_service
from app.connections import ConnectionManager
from app.database import database
from app.messages import MessageService
from app.models import User
from app.schemas import MessageOut, MessageSend

router = APIRouter(tags=["messages"])
manager = ConnectionManager()

WS_UNAUTHORIZED = 4401


@router.get(
    "/messages",
    response_model=list[MessageOut],
    summary="與指定對象的歷史訊息",
    description="回傳雙向訊息，依時間由舊到新排序，最多最近 100 筆。",
    responses={401: {"description": "token 無效"}},
)
def get_history(
    peer_id: uuid.UUID,
    user: User = Depends(get_current_user),
    session: Session = Depends(database.get_session),
):
    return MessageService(session).history(user.id, peer_id)


def _store_message(sender_id: uuid.UUID, body: MessageSend) -> dict | None:
    with database.session_factory() as session:
        service = MessageService(session)
        if not service.recipient_exists(body.recipient_id):
            return None
        message = service.save(sender_id, body)
        return MessageOut.model_validate(message).model_dump(mode="json")


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: str = ""):
    user_id = token_service.decode(token)
    if not user_id:
        await websocket.close(code=WS_UNAUTHORIZED)
        return

    await websocket.accept()
    manager.add(user_id, websocket)
    try:
        while True:
            raw = await websocket.receive_json()
            try:
                body = MessageSend.model_validate(raw)
            except ValidationError:
                await websocket.send_json({"error": "invalid message"})
                continue
            payload = await run_in_threadpool(_store_message, user_id, body)
            if payload is None:
                await websocket.send_json({"error": "recipient not found"})
                continue
            await manager.send_to_user(body.recipient_id, payload)
            if body.recipient_id != user_id:
                await manager.send_to_user(user_id, payload)
    except WebSocketDisconnect:
        pass
    finally:
        manager.remove(user_id, websocket)
