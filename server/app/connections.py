import asyncio
import uuid
from collections import defaultdict
from collections.abc import Callable, Collection

from fastapi import WebSocket

WS_UNAUTHORIZED = 4401
WS_DEVICE_REVOKED = 4403


class ConnectionManager:
    def __init__(self):
        self._connections: dict[uuid.UUID, dict[WebSocket, uuid.UUID | None]] = defaultdict(dict)
        # 已連線但尚未通過裝置認證；不接收任何轉送，只為了讓撤銷能關閉它們。
        self._pending: dict[WebSocket, tuple[uuid.UUID, uuid.UUID]] = {}
        # 連線使用的登入（token 的 `jti`）；延長登入會換 token，但登入不變。
        self._logins: dict[WebSocket, uuid.UUID] = {}

    def add(
        self,
        user_id: uuid.UUID,
        websocket: WebSocket,
        device_id: uuid.UUID | None = None,
        login_id: uuid.UUID | None = None,
    ) -> None:
        self._connections[user_id][websocket] = device_id
        if login_id is not None:
            self._logins[websocket] = login_id

    def add_pending(
        self, user_id: uuid.UUID, websocket: WebSocket, device_id: uuid.UUID, login_id: uuid.UUID | None = None
    ) -> None:
        self._pending[websocket] = (user_id, device_id)
        if login_id is not None:
            self._logins[websocket] = login_id

    def authenticate(self, user_id: uuid.UUID, websocket: WebSocket) -> bool:
        """pending → 已認證；連線在認證期間已被關閉（例如裝置撤銷）時回傳 False。"""
        pending = self._pending.pop(websocket, None)
        if pending is None or pending[0] != user_id:
            return False
        self.add(user_id, websocket, pending[1])
        return True

    def authenticated_device(self, user_id: uuid.UUID, login_id: uuid.UUID) -> uuid.UUID | None:
        """以該次登入完成認證的裝置；沒有連線，或同一登入對應多個裝置時回傳 None。"""
        devices = {
            device_id
            for websocket, device_id in self._connections.get(user_id, {}).items()
            if device_id is not None and self._logins.get(websocket) == login_id
        }
        return devices.pop() if len(devices) == 1 else None

    def remove(self, user_id: uuid.UUID, websocket: WebSocket) -> None:
        self._pending.pop(websocket, None)
        self._logins.pop(websocket, None)
        sockets = self._connections.get(user_id)
        if sockets is None:
            return
        sockets.pop(websocket, None)
        if not sockets:
            del self._connections[user_id]

    async def send_to_user(self, user_id: uuid.UUID, payload: dict, device_id: uuid.UUID | None = None) -> int:
        """回傳成功送達的連線數。"""
        delivered = 0
        for websocket, socket_device in list(self._connections.get(user_id, {}).items()):
            if device_id is not None and socket_device != device_id:
                continue
            try:
                await websocket.send_json(payload)
                delivered += 1
            except Exception:
                self.remove(user_id, websocket)
        return delivered

    async def close_device(self, device_id: uuid.UUID) -> None:
        await self._close(lambda _, connected_device: connected_device == device_id, WS_DEVICE_REVOKED)

    async def close_logins(self, login_ids: Collection[uuid.UUID]) -> None:
        """關閉以這些登入開啟的所有連線，包含以其他裝置認證的連線。"""
        await self._close(lambda websocket, _: self._logins.get(websocket) in login_ids, WS_UNAUTHORIZED)

    async def _close(self, matches: Callable[[WebSocket, uuid.UUID | None], bool], code: int) -> None:
        """先全部停止轉送再關閉，對方不回應關閉時不會拖延其他連線。"""
        targets = [
            (user_id, websocket) for websocket, (user_id, device_id) in self._pending.items()
            if matches(websocket, device_id)
        ]
        targets += [
            (user_id, websocket)
            for user_id, sockets in self._connections.items()
            for websocket, device_id in sockets.items()
            if matches(websocket, device_id)
        ]
        for user_id, websocket in targets:
            self.remove(user_id, websocket)
        await asyncio.gather(*(websocket.close(code=code) for _, websocket in targets), return_exceptions=True)


manager = ConnectionManager()
