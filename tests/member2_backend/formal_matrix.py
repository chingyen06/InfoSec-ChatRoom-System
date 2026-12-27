"""Missing formal-entry device and account isolation cases; no fixture providers."""

import asyncio
from contextlib import AsyncExitStack
import secrets
from uuid import uuid4
from unittest.mock import patch

import pytest

from client.application.auth import StaleOperationError
from client.application.formal import formal_application
from client.application.handshakes import HandshakeError
from client.application.handshake_events import HandshakeFailure
from client.application.lifecycle import LifecycleStatus
from client.application.echo_events import EchoOutcome
from client.application.messaging_events import PlaintextReceived, SenderEchoReceived
from client.application.safety import SafetyBlocked, SafetyState
from client.config import ClientSettings
from client.storage.outbox import OutboxRepository
from client.transport.websocket_backend import connect_websocket
from tests.device.backend_auth import run_backend
from tests.member2_backend.device_reconnect import TraceSocket


async def device(url, server_id, root, cleanup, credentials, *, register=False):
    app = formal_application(ClientSettings.from_env({}, rest_url=url, data_dir=str(root)), server_id=server_id)
    cleanup.push_async_callback(app.close)
    if register:
        await app.register(url, *credentials)
    login = await app.login(url, *credentials)
    secret = secrets.token_bytes(32)
    await app.create_device_keys("formal-matrix", secret)
    context = (await app.initialize_device()).context
    return app, credentials[0], login.context.scope.account_id, context, secret


def credentials():
    return "u" + uuid4().hex[:12], secrets.token_hex(16)


async def pair(a, b):
    evidence = [(await local[0].initialize_trust(origin=local[3])).value.local_fingerprints for local in (a, b)]
    for index, (local, peer) in enumerate(((a, b), (b, a))):
        inspection = (await local[0].inspect_device_trust(peer[1], peer[3].device_id, origin=local[3])).value
        await local[0].approve_device_trust(inspection.ticket, evidence[1-index], confirmed=True, origin=local[3])


async def connect(*clients):
    for local in clients:
        assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED


async def session(a, b):
    await b[0].prepare_peer(a[1], a[3].device_id)
    sid = (await a[0].start_handshake(b[1], b[3].device_id)).session.session_id
    for local in (a, b):
        while not any(row.session_id == sid and row.state == "active"
                      for row in (await local[0].chat_updates()).value.sessions):
            await asyncio.sleep(.01)
    return sid


async def exchange(a, b, sid):
    local_id, text = str(uuid4()), secrets.token_hex(24)
    await a[0].chat_send(local_id=local_id, session_id=sid, peer_user_id=b[2],
                         peer_device_id=b[3].device_id, text=text)
    outbox = OutboxRepository(a[0]._database, a[3].scope, a[0]._device_integrations.key_access.root)
    while (message_id := outbox.get(local_id, a[3].device_id).server_message_id) is None:
        await asyncio.sleep(.01)
    while (value := (await b[0].local_content(message_id)).value).plaintext is None:
        await asyncio.sleep(.01)
    assert value.plaintext == text.encode()
    return message_id


async def isolation(endpoint, server_id, root):
    url, account = f"http://{endpoint}", credentials()
    async with AsyncExitStack() as cleanup:
        a1 = await device(url, server_id, root / "a1", cleanup, account, register=True)
        a2 = await device(url, server_id, root / "a2", cleanup, account)
        b = await device(url, server_id, root / "b", cleanup, credentials(), register=True)
        assert a1[2] == a2[2] and a1[3].device_id != a2[3].device_id
        await pair(a1, b)
        assert (await a2[0].trust_view(origin=a2[3])).value.status == "first_use"
        await a2[0].initialize_trust(origin=a2[3])
        traces = []
        async def traced(url, **options):
            socket = TraceSocket(await connect_websocket(url, **options))
            traces.append(socket)
            return socket
        with patch("client.device.integration.connect_websocket", traced):
            await connect(a1, a2, b)
        for local, remote in ((a2, b), (b, a2)):
            with pytest.raises(HandshakeError) as blocked:
                await local[0].prepare_peer(remote[1], remote[3].device_id)
            assert blocked.value.reason is HandshakeFailure.UNTRUSTED
        sid = await session(a1, b)
        mid = await exchange(a1, b, sid)
        assert not any(isinstance(event, (PlaintextReceived, SenderEchoReceived, EchoOutcome))
            for event in (await a2[0].chat_updates()).value.batch.events)
        assert not (await a2[0].chat_updates()).value.sessions
        assert (await a2[0].local_content(mid)).value.plaintext is None
        assert not (await a2[0].refresh_recent_history(b[2], device_id=a2[3].device_id)).value.fetched
        assert not OutboxRepository(a2[0]._database, a2[3].scope).list_items(a2[3].device_id)
        assert traces[1].received == ["auth_challenge", "auth_ok"]
        assert list((root / "a1").rglob("trust.v1")) != list((root / "a2").rglob("trust.v1"))


async def revocation_isolation(endpoint, server_id, root):
    url, account = f"http://{endpoint}", credentials()
    async with AsyncExitStack() as cleanup:
        a1 = await device(url, server_id, root / "a1", cleanup, account, register=True)
        a2 = await device(url, server_id, root / "a2", cleanup, account)
        b = await device(url, server_id, root / "b", cleanup, credentials(), register=True)
        await pair(a2, b)
        await connect(a1, a2, b)
        sid = await session(a2, b)
        revoked = (await a1[0].revoke_local_device(a1[3].device_id, confirmed=True, server=True, origin=a1[3])).value
        assert revoked.keys and revoked.metadata and revoked.server == "confirmed"
        assert (await a2[0].chat_updates()).value.safety.state is SafetyState.CONNECTED
        await exchange(a2, b, sid)
        await exchange(b, a2, sid)
        with pytest.raises(SafetyBlocked):
            await a1[0].start_messaging()


async def account_switch(endpoint, server_id, root):
    url = f"http://{endpoint}"
    alias = url.replace("127.0.0.1", "localhost")
    async with AsyncExitStack() as cleanup:
        first = credentials()
        a = await device(url, server_id, root, cleanup, first, register=True)
        app = a[0]
        await connect(a)
        old = app._messaging._run
        second = credentials()
        await app._auth.register(*second)
        changed = await app.login(url, *second)
        assert changed.context.scope != a[3].scope
        assert not old.alive and not old.plaintext
        assert app._device_integrations._bundle is None
        with pytest.raises(StaleOperationError):
            await app.client_safety(origin=a[3])
        with pytest.raises(SafetyBlocked):
            await app.start_messaging()
        await app.logout()
        # A distinct configured URL namespace must not inherit the old grant.
        alternate = formal_application(ClientSettings.from_env({}, rest_url=alias, data_dir=str(root)),
            endpoints={url: server_id, alias: server_id})
        cleanup.push_async_callback(alternate.close)
        await alternate.login(alias, *first)
        with pytest.raises(SafetyBlocked):
            await alternate.start_messaging()
        assert (await alternate.unlock_device_keys(a[4])).value.status == "missing"
        await alternate.close()
        await app.login(url, *first)
        assert (await app.unlock_device_keys(a[4])).value.unlocked
        restored = (await app.initialize_device()).context
        assert restored.device_id == a[3].device_id and restored.login_id != a[3].login_id
        await connect((app, *a[1:]))
        assert not (await app.chat_updates()).value.sessions


def test_formal_same_account_trust_and_sender_echo_are_device_scoped(tmp_path):
    run_backend(tmp_path, isolation)


def test_formal_revoking_one_connected_device_preserves_other_device_traffic(tmp_path):
    run_backend(tmp_path, revocation_isolation)


def test_formal_account_logout_and_configured_url_switch_retire_identity(tmp_path):
    run_backend(tmp_path, account_switch)
