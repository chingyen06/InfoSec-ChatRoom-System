import uuid

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from app.auth import get_current_user, token_service
from app.connections import WS_DEVICE_REVOKED, manager
from app.database import database
from app.devices import DeviceService
from app.key_exchange import KeyExchangeRelay, RelayTarget, handshake_registry
from app.messages import MessageService, SaveResult
from app.models import User
from app.routing import ServiceError
from app.schemas import FRAME_VERSION, KeyExchangeSend, MessageOut, MessageSend, WsFrame
from app.validation import strict_json_loads

router = APIRouter(tags=["messages"])

WS_UNAUTHORIZED = 4401


@router.get(
    "/messages",
    response_model=list[MessageOut],
    summary="與指定對象的歷史訊息",
    description="回傳雙向訊息，依時間由舊到新排序，最多最近 100 筆。`device_id` 僅回傳與該裝置相關的訊息，"
    "`session_id` 僅回傳該 Session 的訊息。金鑰協商封包不寫入歷史。",
    responses={401: {"description": "token 無效"}},
)
def get_history(
    peer_id: uuid.UUID,
    device_id: uuid.UUID | None = None,
    session_id: uuid.UUID | None = None,
    type: str | None = Query(default=None, pattern="^(message|key_exchange)$"),
    user: User = Depends(get_current_user),
    session: Session = Depends(database.get_session),
):
    return MessageService(session).history(user.id, peer_id, device_id, type, session_id)


def _frame(frame_type: str, data: dict) -> dict:
    return {"v": FRAME_VERSION, "type": frame_type, "data": data}


def _error(code: str, detail: str) -> dict:
    return {"v": FRAME_VERSION, "type": "error", "code": code, "detail": detail}


def _parse_frame(raw_text: str) -> MessageSend | KeyExchangeSend:
    raw = strict_json_loads(raw_text)
    if not isinstance(raw, dict):
        raise ValueError("frame must be a JSON object")
    if "data" not in raw:
        return MessageSend.model_validate(raw)
    frame = WsFrame.model_validate(raw)
    if frame.type == "key_exchange":
        return KeyExchangeSend.model_validate(frame.data)
    return MessageSend.model_validate(frame.data)


def _open_device(user_id: uuid.UUID, device_id: uuid.UUID) -> bool:
    with database.session_factory() as session:
        service = DeviceService(session)
        device = service.get_active_of_user(device_id, user_id)
        if not device:
            return False
        service.touch(device)
        return True


def _store_message(sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, body: MessageSend) -> tuple[dict, bool]:
    with database.session_factory() as session:
        result: SaveResult = MessageService(session).save(sender_id, sender_device_id, body)
        return MessageOut.model_validate(result.message).model_dump(mode="json"), result.created


def _authorize_key_exchange(
    sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, body: KeyExchangeSend
) -> RelayTarget:
    with database.session_factory() as session:
        return KeyExchangeRelay(session, handshake_registry).authorize(sender_id, sender_device_id, body)


class ConnectionHandler:
    """處理單一 WebSocket 連線送出的 frame；傳送者身分一律取自已驗證的 token 與 device_id。"""

    def __init__(self, websocket: WebSocket, user_id: uuid.UUID, device_id: uuid.UUID | None):
        self._websocket = websocket
        self._user_id = user_id
        self._device_id = device_id

    async def handle(self, raw_text: str) -> None:
        try:
            body = _parse_frame(raw_text)
        except (ValueError, ValidationError):
            await self._websocket.send_json(_error("invalid_message", "invalid message"))
            return
        try:
            if isinstance(body, KeyExchangeSend):
                await self._relay_key_exchange(body)
            else:
                await self._deliver_message(body)
        except ServiceError as error:
            await self._websocket.send_json(_error(error.code, error.detail))

    async def _deliver_message(self, body: MessageSend) -> None:
        payload, created = await run_in_threadpool(_store_message, self._user_id, self._device_id, body)
        frame = _frame("message", payload)
        if not created:
            await self._websocket.send_json(frame)
            return
        await manager.send_to_user(body.recipient_id, frame, body.recipient_device_id)
        if body.recipient_id != self._user_id:
            await manager.send_to_user(self._user_id, frame)

    async def _relay_key_exchange(self, body: KeyExchangeSend) -> None:
        target = await run_in_threadpool(_authorize_key_exchange, self._user_id, self._device_id, body)
        frame = _frame(
            "key_exchange",
            {
                "sender_id": str(self._user_id),
                "sender_device_id": str(self._device_id),
                "recipient_id": str(target.recipient_id),
                "recipient_device_id": str(target.recipient_device_id),
                "payload": body.payload.model_dump(mode="json"),
            },
        )
        if not await manager.send_to_user(target.recipient_id, frame, target.recipient_device_id):
            raise ServiceError("device_offline", "recipient device is not connected")
        await self._websocket.send_json(
            _frame("key_exchange_ack", {"session_id": str(target.session_id), "payload_type": target.payload_type})
        )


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
    handler = ConnectionHandler(websocket, user_id, device_id)
    try:
        while True:
            await handler.handle(await websocket.receive_text())
    except WebSocketDisconnect:
        pass
    finally:
        manager.remove(user_id, websocket)
