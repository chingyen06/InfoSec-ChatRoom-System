import asyncio
import logging
import uuid
from dataclasses import dataclass

from fastapi import APIRouter, Depends, Query, WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool
from starlette.websockets import WebSocketState

from app.auth import authenticate_token, get_current_user, token_service
from app.config import settings
from app.connection_auth import DeviceAuthenticator
from app.connections import WS_DEVICE_REVOKED, WS_UNAUTHORIZED, manager
from app.database import database
from app.devices import DeviceService
from app.frames import error_frame, ws_frame
from app.key_exchange import KeyExchangeRelay, RelayTarget, handshake_registry
from app.login_expiry import LoginExpiryWatcher
from app.messages import MessageService, SaveResult
from app.models import User
from app.rate_limit import FramePacer
from app.routing import ServiceError
from app.schemas import (
    PROTOCOL_VERSION,
    KeyExchangeSend,
    MessageOut,
    MessageSend,
    WsFrame,
)
from app.validation import strict_json_loads

router = APIRouter(tags=["messages"])
logger = logging.getLogger(__name__)
frame_pacer = FramePacer(settings.ws_frames_per_second, settings.ws_frame_burst)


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


def _error_reference(body: MessageSend | KeyExchangeSend) -> dict | None:
    """讓 Client 對應到被拒絕的加密訊息；其他 frame 沒有 `sequence`，不提供。"""
    if not isinstance(body, MessageSend) or body.version < PROTOCOL_VERSION:
        return None
    return body.model_dump(mode="json", include={"recipient_device_id", "session_id", "sequence"})


def _is_active_device(user_id: uuid.UUID, device_id: uuid.UUID) -> bool:
    with database.session_factory() as session:
        return DeviceService(session).get_active_of_user(device_id, user_id) is not None


@dataclass(frozen=True)
class StoredMessage:
    id: uuid.UUID
    payload: dict
    pending: bool


def _store_message(sender_id: uuid.UUID, sender_device_id: uuid.UUID | None, body: MessageSend) -> StoredMessage:
    with database.session_factory() as session:
        result: SaveResult = MessageService(session).save(sender_id, sender_device_id, body)
        payload = MessageOut.model_validate(result.message).model_dump(mode="json")
        return StoredMessage(result.message.id, payload, result.message.delivered_at is None)


def _mark_delivered(message_id: uuid.UUID) -> None:
    with database.session_factory() as session:
        MessageService(session).mark_delivered(message_id)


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

    async def serve(self) -> None:
        """讀取 frame 直到任一端關閉連線。"""
        while self._websocket.application_state == WebSocketState.CONNECTED:
            event = await self._websocket.receive()
            if event["type"] == "websocket.disconnect" or self._websocket.application_state != WebSocketState.CONNECTED:
                return  # 等待期間連線已被撤銷流程關閉時，不再處理剛收到的 frame
            if delay := frame_pacer.reserve((self._user_id, self._device_id)):
                await asyncio.sleep(delay)
                if self._websocket.application_state != WebSocketState.CONNECTED:
                    return
            await self.handle(event.get("text"))

    async def handle(self, raw_text: str | None) -> None:
        """處理單一 frame（None 代表 binary frame）；任何失敗都以 error frame 回報，不中斷連線。"""
        try:
            if raw_text is None:
                raise ValueError("binary frames are not supported")
            body = _parse_frame(raw_text)
        except (ValueError, ValidationError, RecursionError):
            await self._websocket.send_json(error_frame("invalid_message", "invalid message"))
            return
        try:
            if isinstance(body, KeyExchangeSend):
                await self._relay_key_exchange(body)
            else:
                await self._deliver_message(body)
        except ServiceError as error:
            await self._websocket.send_json(error_frame(error.code, error.detail, _error_reference(body)))
        except WebSocketDisconnect:
            raise
        except Exception as error:
            # 例外訊息可能含封包內容，只記錄型別
            logger.error("frame handling failed: %s", type(error).__name__)
            await self._websocket.send_json(
                error_frame("server_error", "temporary server error, retry later", _error_reference(body))
            )

    async def _deliver_message(self, body: MessageSend) -> None:
        stored = await run_in_threadpool(_store_message, self._user_id, self._device_id, body)
        frame = ws_frame("message", stored.payload)
        if stored.pending and await manager.send_to_user(body.recipient_id, frame, body.recipient_device_id):
            await run_in_threadpool(_mark_delivered, stored.id)
        await self._echo(body, frame, stored.pending)

    async def _echo(self, body: MessageSend, frame: dict, forwarded: bool) -> None:
        """只回給傳送裝置，同帳號的其他裝置沒有該 Session。"""
        already_received = (
            forwarded
            and body.recipient_id == self._user_id
            and body.recipient_device_id == self._device_id
        )
        if not already_received:
            await manager.send_to_user(self._user_id, frame, self._device_id)

    async def _relay_key_exchange(self, body: KeyExchangeSend) -> None:
        target = await run_in_threadpool(_authorize_key_exchange, self._user_id, self._device_id, body)
        frame = ws_frame(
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
            ws_frame("key_exchange_ack", {"session_id": str(target.session_id), "payload_type": target.payload_type})
        )


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket, token: str = "", device_id: uuid.UUID | None = None):
    claims = token_service.decode(token)
    if not claims:
        await websocket.close(code=WS_UNAUTHORIZED)
        return
    user_id = claims.user_id
    if device_id is not None and not await run_in_threadpool(_is_active_device, user_id, device_id):
        await websocket.close(code=WS_DEVICE_REVOKED)
        return
    if not await run_in_threadpool(authenticate_token, token):
        await websocket.close(code=WS_UNAUTHORIZED)
        return

    await websocket.accept()
    handler = ConnectionHandler(websocket, user_id, device_id)
    expiry = asyncio.create_task(LoginExpiryWatcher(manager, websocket, claims).run())
    try:
        if device_id is None:
            manager.add(user_id, websocket, login_id=claims.session_id)  # 沒有裝置身分，送出的 frame 一律被拒絕
        else:
            manager.add_pending(user_id, websocket, device_id, claims.session_id)
            if not await DeviceAuthenticator(websocket, claims, device_id).run():
                return
        await handler.serve()
    except WebSocketDisconnect:
        pass
    finally:
        expiry.cancel()
        manager.remove(user_id, websocket)
