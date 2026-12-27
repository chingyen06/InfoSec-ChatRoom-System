import uuid
from collections import defaultdict

from fastapi import WebSocket

WS_DEVICE_REVOKED = 4403


class ConnectionManager:
    def __init__(self):
        self._connections: dict[uuid.UUID, dict[WebSocket, uuid.UUID | None]] = defaultdict(dict)
        # 已連線但尚未通過裝置認證；不接收任何轉送，只為了讓撤銷能關閉它們。
        self._pending: dict[WebSocket, tuple[uuid.UUID, uuid.UUID]] = {}
        self._tokens: dict[WebSocket, str] = {}

    def add(self, user_id: uuid.UUID, websocket: WebSocket, device_id: uuid.UUID | None = None) -> None:
        self._connections[user_id][websocket] = device_id

    def add_pending(
        self, user_id: uuid.UUID, websocket: WebSocket, device_id: uuid.UUID, token: str | None = None
    ) -> None:
        self._pending[websocket] = (user_id, device_id)
        if token is not None:
            self._tokens[websocket] = token

    def authenticate(self, user_id: uuid.UUID, websocket: WebSocket) -> bool:
        """pending → 已認證；連線在認證期間已被關閉（例如裝置撤銷）時回傳 False。"""
        pending = self._pending.pop(websocket, None)
        if pending is None or pending[0] != user_id:
            return False
        self.add(user_id, websocket, pending[1])
        return True

    def authenticated_device(self, user_id: uuid.UUID, token: str) -> uuid.UUID | None:
        """以該 token 完成認證的裝置；沒有連線，或同一 token 對應多個裝置時回傳 None。"""
        devices = {
            device_id
            for websocket, device_id in self._connections.get(user_id, {}).items()
            if device_id is not None and self._tokens.get(websocket) == token
        }
        return devices.pop() if len(devices) == 1 else None

    def remove(self, user_id: uuid.UUID, websocket: WebSocket) -> None:
        self._pending.pop(websocket, None)
        self._tokens.pop(websocket, None)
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
        for websocket, (_, pending_device) in list(self._pending.items()):
            if pending_device != device_id:
                continue
            self._pending.pop(websocket, None)
            self._tokens.pop(websocket, None)
            try:
                await websocket.close(code=WS_DEVICE_REVOKED)
            except Exception:
                pass
        for user_id, sockets in list(self._connections.items()):
            for websocket, socket_device in list(sockets.items()):
                if socket_device != device_id:
                    continue
                self.remove(user_id, websocket)
                try:
                    await websocket.close(code=WS_DEVICE_REVOKED)
                except Exception:
                    pass


manager = ConnectionManager()
