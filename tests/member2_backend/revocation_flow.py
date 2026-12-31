"""P2 revocation coordination against a disposable real Backend and real P3 SDK."""

import asyncio
import json
import secrets
import httpx
from contextlib import AsyncExitStack
from unittest.mock import AsyncMock, patch
from uuid import uuid4

from client.application.context import ApplicationContractError
from client.application.formal import formal_application
from client.application.lifecycle import LifecycleStatus
from client.config import ClientSettings
from client.device.secure import SecureDeviceProvider
from client.storage.outbox import OutboxRepository
from client.transport.websocket_backend import connect_websocket
from tests.client.trust_fixtures import peer
from tests.device.backend_auth import run_backend


class GateSocket:
    def __init__(self, socket):
        self.socket, self.block = socket, False
        self.entered, self.release = asyncio.Event(), asyncio.Event()
        self.messages_written, self.closed = 0, False

    async def recv(self):
        return await self.socket.recv()

    async def send(self, frame):
        message = json.loads(frame).get("type") == "message"
        if message and self.block:
            self.entered.set()
            await self.release.wait()
        if message:
            self.messages_written += 1
        await self.socket.send(frame)

    async def close(self):
        await self.socket.close()
        self.closed = True


async def client(url, server_id, root, cleanup, name):
    app = formal_application(ClientSettings.from_env({}, rest_url=url, data_dir=str(root / name)), server_id=server_id)
    cleanup.push_async_callback(app.close)
    username, password = "u" + uuid4().hex[:12], secrets.token_hex(16)
    await app.register(url, username, password)
    login = await app.login(url, username, password)
    await app.create_device_keys(name, secrets.token_bytes(32))
    context = (await app.initialize_device()).context
    return app, username, login.context.scope.account_id, context


async def confirmed_exercise(endpoint, server_id, root):
    url = f"http://{endpoint}"
    async with AsyncExitStack() as cleanup:
        a, b = [await client(url, server_id, root, cleanup, name) for name in ("alice", "bob")]
        evidence = [(await value[0].initialize_trust(origin=value[3])).value.local_fingerprints for value in (a, b)]
        for index, (local, remote) in enumerate(((a, b), (b, a))):
            inspection = (await local[0].inspect_device_trust(remote[1], remote[3].device_id, origin=local[3])).value
            await local[0].approve_device_trust(inspection.ticket, evidence[1-index], confirmed=True, origin=local[3])
        sockets = []
        async def connector(url, **options):
            socket = GateSocket(await connect_websocket(url, **options))
            sockets.append(socket)
            return socket
        with patch("client.device.integration.connect_websocket", connector):
            for local in (a, b):
                assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED
            await b[0].prepare_peer(a[1], a[3].device_id)
            sid = (await a[0].start_handshake(b[1], b[3].device_id)).session.session_id
            for local in (a, b):
                while not any(item.session_id == sid and item.state == "active"
                              for item in (await local[0].chat_updates()).value.sessions):
                    await asyncio.sleep(.01)
            preview = (await a[0].peer_revocation_view(b[2], b[3].device_id, origin=a[3])).value
            socket, local_id = sockets[0], str(uuid4())
            socket.block = True
            sending = asyncio.create_task(a[0].chat_send(local_id=local_id, session_id=sid,
                peer_user_id=b[2], peer_device_id=b[3].device_id, text="must not reach the wire"))
            await asyncio.wait_for(socket.entered.wait(), 5)
            repository = OutboxRepository(a[0]._database, a[3].scope, a[0]._device_integrations.key_access.root)
            before = repository.get(local_id, a[3].device_id)
            queued = asyncio.create_task(a[0].retry_message(local_id))
            await asyncio.sleep(0)
            runtime_id = a[0]._messaging.view.runtime_id
            bundle = a[0]._device_integrations._bundle
            revoking = asyncio.create_task(a[0].revoke_peer_trust(preview.ticket, confirmed=True, origin=a[3]))
            while a[0]._revocation_policy.allowed(a[3], b[2], b[3].device_id):
                await asyncio.sleep(.001)
            assert not revoking.done()
            socket.release.set()
            revoked = (await revoking).value
            results = await asyncio.gather(sending, queued, return_exceptions=True)
            assert revoked.accepted and revoked.trust
            assert results[0].value.value.status.value == "result_unknown"
            assert isinstance(results[1], ApplicationContractError)
            assert not socket.closed and socket.messages_written == 1
            assert a[0]._device_integrations._bundle is bundle
            assert a[0]._messaging.view.runtime_id == runtime_id
            after = repository.get(local_id, a[3].device_id)
            assert (before.frame_json, before.session_id, before.sequence) == (after.frame_json, after.session_id, after.sequence)
            assert after.state.value in ("sending", "unknown", "stored")
            assert (await a[0].start_messaging()).status is LifecycleStatus.CONNECTED
            try:
                await a[0].retry_message(local_id)
            except ApplicationContractError:
                pass
            else:
                raise AssertionError("Revoked peer replay was allowed")
            extra, _ = peer()
            registration = await a[0]._auth.request("POST", "/devices", json_body={"name": "untouched",
                "x25519_public_key": extra.x25519_public_key, "ed25519_public_key": extra.ed25519_public_key})
            other_id = registration.value["id"]
            local = (await a[0].revoke_local_device(a[3].device_id, confirmed=True, server=True, origin=a[3])).value
            assert local.accepted and local.keys and local.metadata and local.server == "confirmed"
            # The revoked device's own login ends with it, so the peer reads the directory.
            devices = (await b[0]._auth.request("GET", "/users/" + a[1] + "/devices")).value
            assert [item["id"] for item in devices] == [other_id]
            assert (await b[0].messaging_view()).status is LifecycleStatus.CONNECTED


async def hint_exercise(endpoint, server_id, root):
    url = f"http://{endpoint}"
    async with AsyncExitStack() as cleanup:
        app, _, _, context = await client(url, server_id, root, cleanup, "hint")
        provider = app._device_integrations.key_access.provider_for(context)
        assert (await app.start_messaging()).status is LifecycleStatus.CONNECTED
        with patch.object(SecureDeviceProvider, "revoke", new_callable=AsyncMock) as permanent:
            # A separate authenticated caller models server revocation elsewhere;
            # the app correctly cancels its own bound REST jobs on 4403 unbinding.
            async with httpx.AsyncClient(base_url=url, trust_env=False) as external:
                response = await external.delete("/devices/" + context.device_id,
                    headers={"Authorization": "Bearer " + app._auth.current_session.context.access_token})
                response.raise_for_status()
            while (await app.messaging_view()).status is LifecycleStatus.CONNECTED:
                await asyncio.sleep(.01)
            await app._device_integrations.drain()
            permanent.assert_not_called()
        assert await provider.load_identity(context.scope) is not None
        data = await app._revocation_policy.refresh(context.scope)
        assert not data["locals"] and not data["peers"]
        assert app._device_integrations._bundle is None


def test_confirmed_peer_revocation_drains_inflight_blocks_queued_and_preserves_runtime(tmp_path):
    run_backend(tmp_path, confirmed_exercise)


def test_backend_4403_suspends_without_permanent_local_authorization(tmp_path):
    run_backend(tmp_path, hint_exercise)
