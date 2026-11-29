import json
import uuid

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.auth import get_current_user, token_service
from app.connections import WS_DEVICE_REVOKED, manager
from app.database import database
from app.devices import DeviceService
from app.messages import MessageError, MessageService
from app.models import User
from app.schemas import MessageOut, MessageSend, WsFrame

router = APIRouter(tags=["messages"])

WS_UNAUTHORIZED = 4401


@router.get(
    "/messages",
    response_model=list[MessageOut],
    summary="與指定對象的歷史訊息",
    description="回傳雙向訊息，依時間由舊到新排序，最多最近 100 筆。`device_id` 僅回傳與該裝置相關的訊息。",
    responses={401: {"description": "token 無效"}},
)
def get_history(
    peer_id: uuid.UUID,
    device_id: uuid.UUID | None = None,
    type: str | None = Query(default=None, pattern="^(message|key_exchange)$"),
    user: User = Depends(get_current_user),
    session: Session = Depends(database.get_session),
):
    return MessageService(session).history(user.id, peer_id, device_id, type)


def _frame(frame_type: str, data: dict) -> dict:
    return {"v": 1, "type": frame_type, "data": data}


def _error(code: str, detail: str) -> dict:
    return {"v": 1, "type": "error", "code": code, "detail": detail}


def _parse_send(raw) -> MessageSend:
    if isinstance(raw, dict) and "data" in raw:
        frame = WsFrame.model_validate(raw)
        return MessageSend.model_validate({**frame.data, "type": frame.type})
    return MessageSend.model_validate(raw)


def _open_device(user_id: uuid.UUID, device_id: uuid.UUID) -> bool:
    with database.session_factory() as session:
        service = DeviceService(session)
        device = service.get_active_of_user(device_id, user_id)
        if not device:
            return False
        service.touch(device)
        return True


def _store_message(sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, body: MessageSend) -> dict:
    with database.session_factory() as session:
        message = MessageService(session).save(sender_id, sender_device_id, body)
        return MessageOut.model_validate(message).model_dump(mode="json")


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: str = "", device_id: uuid.UUID | None = None):
    user_id = token_service.decode(token)
    if not user_id:
        await websocket.close(code=WS_UNAUTHORIZED)
        return
    if device_id is not None and not await run_in_threadpool(_open_device, user_id, device_id):
        await websocket.close(code=WS_DEVICE_REVOKED)
        return

    await websocket.accept()
    manager.add(user_id, websocket, device_id)
    try:
        while True:
            try:
                raw = json.loads(await websocket.receive_text())
                body = _parse_send(raw)
            except (ValueError, ValidationError):
                await websocket.send_json(_error("invalid_message", "invalid message"))
                continue
            try:
                payload = await run_in_threadpool(_store_message, user_id, device_id, body)
            except MessageError as error:
                await websocket.send_json(_error(error.code, error.detail))
                continue
            frame = _frame(body.type, payload)
            await manager.send_to_user(body.recipient_id, frame, body.recipient_device_id)
            if body.recipient_id != user_id:
                await manager.send_to_user(user_id, frame)
    except WebSocketDisconnect:
        pass
    finally:
        manager.remove(user_id, websocket)
