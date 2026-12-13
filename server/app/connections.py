import uuid
from collections import defaultdict

from fastapi import WebSocket

WS_DEVICE_REVOKED = 4403


class ConnectionManager:
    def __init__(self):
        self._connections: dict[uuid.UUID, dict[WebSocket, uuid.UUID | None]] = defaultdict(dict)

    def add(self, user_id: uuid.UUID, websocket: WebSocket, device_id: uuid.UUID | None = None) -> None:
        self._connections[user_id][websocket] = device_id

    def remove(self, user_id: uuid.UUID, websocket: WebSocket) -> None:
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
