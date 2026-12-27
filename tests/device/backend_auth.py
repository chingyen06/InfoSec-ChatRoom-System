"""Explicit integration test with server dependencies and an isolated local PostgreSQL cluster.

Run separately from client-only pytest. P33_TEST_DATA_DIR must identify the disposable
cluster used by the backend settings. Never run against an application database.
"""

import asyncio
import os
import secrets
import socket
from pathlib import Path
from uuid import uuid4

import httpx
import pytest
import uvicorn

from client.application.context import ContextStamp
from client.device.authentication import authenticate_device
from client.device.secure import SecureDeviceProvider
from client.domain.context import AccountScope
from client.protocol import ProtocolError
from client.transport.websocket_backend import WebSocketFailure, connect_websocket


def test_backend_device_authentication(vault_root):
    run_backend(vault_root, _exercise)


def run_backend(vault_root, exercise):
    directory = os.environ.get("P33_TEST_DATA_DIR")
    if not directory or os.environ.get("POSTGRES_HOST") != "127.0.0.1":
        pytest.fail("A disposable local PostgreSQL cluster is required")

    from app.config import settings
    from app.database import database
    from app.main import app

    with database.engine.connect() as connection:
        actual = connection.exec_driver_sql("SHOW data_directory").scalar_one()
        if not Path(directory).samefile(actual):
            pytest.fail("Unexpected PostgreSQL cluster")

    async def scenario():
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            endpoint = f"127.0.0.1:{listener.getsockname()[1]}"
            server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error"))
            task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(30):
                    while not server.started:
                        if task.done():
                            await task
                            pytest.fail("Server did not start")
                        await asyncio.sleep(0.01)
                    await exercise(endpoint, settings.server_id, vault_root)
            finally:
                server.should_exit = True
                await task

    asyncio.run(scenario())


async def _exercise(endpoint, server_id, vault_root):
    url = f"http://{endpoint}"
    async with httpx.AsyncClient(base_url=url, trust_env=False) as http:
        username = "u" + uuid4().hex[:12]
        credentials = {"username": username, "password": secrets.token_hex(16)}
        (await http.post("/register", json=credentials)).raise_for_status()
        login = (await http.post("/login", json=credentials)).raise_for_status().json()
        token = login["access_token"]
        http.headers["Authorization"] = f"Bearer {token}"
        account = (await http.get(f"/users/{username}")).raise_for_status().json()
        scope = AccountScope(url, account["id"])
        secret = secrets.token_bytes(32)
        provider = SecureDeviceProvider(vault_root, lambda _: secret)
        material = await provider.provision(scope, "integration")
        registration = await http.post("/devices", json={
            "name": material.name,
            "x25519_public_key": material.x25519_public_key,
            "ed25519_public_key": material.ed25519_public_key,
        })
        device_id = registration.raise_for_status().json()["id"]
        identity = await provider.bind_device(material, device_id)
        context = ContextStamp(scope, uuid4(), device_id)
        connections = set()
        for attempt in range(2):
            ws = await connect_websocket(f"ws://{endpoint}/ws?token={token}&device_id={device_id}",
                                         open_timeout=5, close_timeout=3)
            try:
                connections.add(await authenticate_device(ws, context, identity, provider, server_id=server_id))
                if attempt == 1:
                    adapter = await provider.create_adapter(identity, lambda *_: None)
                    (await http.delete(f"/devices/{device_id}")).raise_for_status()
                    with pytest.raises(WebSocketFailure) as closed:
                        await ws.recv()
                    assert closed.value.close_code == 4403
                    assert closed.value.kind == "device_unavailable"
                    await provider.suspend(identity)
                    with pytest.raises(ProtocolError):
                        adapter.start_handshake(peer_user_id=str(uuid4()), peer_device_id=str(uuid4()))
                    assert adapter._handshake._signing_private_key is None
                    assert await provider.load_identity(scope) == identity
            finally:
                await ws.close()
        assert len(connections) == 2
