"""Explicit P2 normal-entry reconnect gate; uses the P3 disposable DB guard."""

import json
import secrets
from unittest.mock import patch
from uuid import uuid4

from client.application.formal import formal_application
from client.application.lifecycle import LifecycleStatus
from client.config import ClientSettings
from client.transport.websocket_backend import connect_websocket
from tests.device.backend_auth import run_backend


class TraceSocket:
    """Keep only frame kinds and connection IDs; never record JWTs or proofs."""

    def __init__(self, socket):
        self.socket = socket
        self.readers = self.max_readers = 0
        self.received, self.sent = [], []
        self.accepted_connection = None
        self.closed = False

    async def recv(self):
        self.readers += 1
        self.max_readers = max(self.max_readers, self.readers)
        try:
            raw = await self.socket.recv()
            frame = json.loads(raw)
            self.received.append(frame["type"])
            if frame["type"] == "auth_ok":
                self.accepted_connection = frame["data"]["connection_id"]
            return raw
        finally:
            self.readers -= 1

    async def send(self, raw):
        self.sent.append(json.loads(raw)["type"])
        await self.socket.send(raw)

    async def close(self):
        await self.socket.close()
        self.closed = True


async def exercise(endpoint, server_id, root):
    url = f"http://{endpoint}"
    config = ClientSettings.from_env({}, rest_url=url, data_dir=str(root))
    app, sockets = formal_application(config, server_id=server_id), []

    async def observed_connector(url, **options):
        traced = TraceSocket(await connect_websocket(url, **options))
        sockets.append(traced)
        return traced

    try:
        username, password = "u" + uuid4().hex[:12], secrets.token_hex(16)
        await app.register(url, username, password)
        await app.login(url, username, password)
        await app.create_device_keys("reconnect", secrets.token_bytes(32))
        await app.initialize_device()
        with patch("client.device.integration.connect_websocket", observed_connector):
            views = []
            for attempt in range(2):
                view = await app.start_messaging()
                assert view.status is LifecycleStatus.CONNECTED
                views.append(view)
                current = sockets[-1]
                assert current.accepted_connection is not None
                assert current.received == ["auth_challenge", "auth_ok"]
                assert current.sent == ["auth_proof"]
                assert current.max_readers == 1
                if attempt == 0:
                    await app.stop_messaging()
                    assert current.closed
            assert len(sockets) == 2
            assert views[0].runtime_id != views[1].runtime_id
            assert sockets[0].accepted_connection != sockets[1].accepted_connection
            await app.logout()
            assert all(socket.closed for socket in sockets)
            assert app._device_integrations._bundle is None
    finally:
        await app.close()


def test_formal_entry_reauthenticates_on_each_lifecycle_restart(tmp_path):
    run_backend(tmp_path, exercise)
