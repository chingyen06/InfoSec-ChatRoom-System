"""Opt-in three-client peer isolation against the disposable real TLS backend."""

import asyncio
import json
import os
from contextlib import AsyncExitStack
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from client.application.context import ApplicationContractError
from client.application.formal import formal_application
from client.application.handshakes import HandshakeError
from client.application.lifecycle import ContentStatus, LifecycleStatus
from client.application.messaging_events import PlaintextReceived
from client.config import ClientSettings
from client.storage.outbox import OutboxRepository
from client.transport.websocket_backend import connect_websocket
from tests.member2_backend.renewal_flow import establish, exchange


URL, WS, SERVER = "https://relay:8443", "wss://relay:8443/ws", "recovery-gate"


class PeerGate:
    """Pause transport writes to one peer; no cryptographic call is replaced."""

    def __init__(self, socket):
        self.socket, self.blocked_device = socket, None
        self.entered, self.release = asyncio.Event(), asyncio.Event()
        self.closed = False
        self.blocked_writes = 0

    async def recv(self):
        return await self.socket.recv()

    async def send(self, raw):
        frame = json.loads(raw)
        if frame["type"] == "message" and frame["data"]["recipient_device_id"] == self.blocked_device:
            self.entered.set()
            await self.release.wait()
            self.blocked_writes += 1
        await self.socket.send(raw)

    async def close(self):
        self.closed = True
        await self.socket.close()


async def received(local, sid, text):
    while True:
        events = (await local[0].messaging_events()).events
        for event in events:
            if isinstance(event, PlaintextReceived) and event.header.session_id == sid and event.plaintext == text:
                return event.unsigned_server_id
        await asyncio.sleep(.01)


async def exercise(root):
    async with AsyncExitStack() as cleanup:
        clients, pins, credentials = [], [], []
        for name in ("alice", "bob", "carol"):
            settings = ClientSettings.from_env({}, rest_url=URL, ws_url=WS, data_dir=str(root / name))
            app = formal_application(settings, server_id=SERVER)
            cleanup.push_async_callback(app.close)
            username, password, secret = "u" + uuid4().hex[:12], os.urandom(16).hex(), os.urandom(32)
            await app.register(URL, username, password)
            login = await app.login(URL, username, password)
            await app.create_device_keys(name, secret)
            ctx = (await app.initialize_device()).context
            pins.append((await app.initialize_trust(origin=ctx)).value.local_fingerprints)
            clients.append((app, username, login.context.scope.account_id, ctx))
            credentials.append((settings, username, password, secret))
        a, b, c = clients
        for left, right in ((0, 1), (1, 0), (0, 2), (2, 0)):
            local, remote = clients[left], clients[right]
            inspection = (await local[0].inspect_device_trust(remote[1], remote[3].device_id, origin=local[3])).value
            await local[0].approve_device_trust(inspection.ticket, pins[right], confirmed=True, origin=local[3])
        sockets = []
        async def connector(url, **options):
            socket = PeerGate(await connect_websocket(url, **options))
            sockets.append(socket)
            return socket
        with patch("client.device.integration.connect_websocket", connector):
            for local in clients:
                assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED
            ab, ac = await establish(a, b), await establish(a, c)
            await exchange(a, b, ab)
            await exchange(a, c, ac)
            message_ids = []
            for remote, sid in ((b, ab), (c, ac)):
                marker = ("cached-" + uuid4().hex).encode()
                await remote[0].chat_send(local_id=str(uuid4()), session_id=sid, peer_user_id=a[2],
                                          peer_device_id=a[3].device_id, text=marker.decode())
                message_ids.append(await asyncio.wait_for(received(a, sid, marker), 15))
            run = a[0]._messaging._run
            runtime, bundle = run.runtime_id, a[0]._device_integrations._bundle
            other_renewal = run.handshake._renewals[b[2], b[3].device_id]
            socket, local_id = sockets[0], str(uuid4())
            socket.blocked_device = c[3].device_id
            decision = (await a[0].peer_revocation_view(c[2], c[3].device_id, origin=a[3])).value
            sending = asyncio.create_task(a[0].chat_send(local_id=local_id, session_id=ac, peer_user_id=c[2],
                peer_device_id=c[3].device_id, text="blocked Carol transport"))
            await asyncio.wait_for(socket.entered.wait(), 10)
            repository = OutboxRepository(a[0]._database, a[3].scope, a[0]._device_integrations.key_access.root)
            original = repository.get(local_id, a[3].device_id)
            queued = asyncio.create_task(a[0].retry_message(local_id))
            other_send = asyncio.create_task(a[0].chat_send(local_id=str(uuid4()), session_id=ab, peer_user_id=b[2],
                peer_device_id=b[3].device_id, text="Bob continues during Carol revocation"))
            revoking = asyncio.create_task(a[0].revoke_peer_trust(decision.ticket, confirmed=True, origin=a[3]))
            while a[0]._revocation_policy.allowed(a[3], c[2], c[3].device_id):
                await asyncio.sleep(.001)
            assert not revoking.done()
            # A shared socket cannot promise to recall a write already entered.
            # Let it drain; cancelling it would disconnect Bob too.
            socket.release.set()
            result = (await asyncio.wait_for(revoking, 20)).value
            outcomes = await asyncio.wait_for(asyncio.gather(sending, queued, other_send, return_exceptions=True), 15)
            assert result.accepted and result.trust
            assert outcomes[0].value.value.status.value == "result_unknown"
            assert isinstance(outcomes[1], ApplicationContractError)
            assert not isinstance(outcomes[2], BaseException)
            await asyncio.wait_for(received(b, ab, b"Bob continues during Carol revocation"), 15)
            assert not any(task.cancelled() for task in (sending, queued, other_send))
            assert a[0]._messaging._run is run and run.runtime_id == runtime
            assert a[0]._device_integrations._bundle is bundle
            assert not socket.closed and socket.blocked_writes == 1
            assert not run.handshake._bridge._closed
            assert run.handshake._renewals[b[2], b[3].device_id] is other_renewal
            assert (c[2], c[3].device_id) not in run.handshake._renewals
            assert run.handshake._sessions[ab].state == "active" and ac not in run.handshake._sessions
            assert (await a[0]._messaging.local_content(message_ids[0])).value.status is ContentStatus.AVAILABLE
            assert (await a[0]._messaging.local_content(message_ids[1])).value.plaintext is None
            assert not run.receiving._completions
            assert local_id not in run.outbox._timers and local_id not in run.outbox._pending_archive
            saved = repository.get(local_id, a[3].device_id)
            assert (original.frame_json, original.sequence, original.attempt_count) == (saved.frame_json, saved.sequence, saved.attempt_count)
            late = "late Carol " + uuid4().hex
            await c[0].chat_send(local_id=str(uuid4()), session_id=ac, peer_user_id=a[2],
                peer_device_id=a[3].device_id, text=late)
            await exchange(a, b, ab)
            assert not any(event.plaintext == late.encode() for event in run.plaintext.values())
            for operation in (lambda: a[0].retry_message(local_id), lambda: a[0].prepare_peer(c[1], c[3].device_id)):
                try:
                    await operation()
                except (ApplicationContractError, HandshakeError):
                    pass
                else:
                    raise AssertionError("Revoked peer accepted new or retry work")
            # Recreate the application using the same public/device files and DB.
            await a[0].close()
            settings, username, password, secret = credentials[0]
            app = formal_application(settings, server_id=SERVER)
            cleanup.push_async_callback(app.close)
            await app.login(URL, username, password)
            await app.unlock_device_keys(secret)
            ctx = (await app.initialize_device()).context
            a = app, username, a[2], ctx
            assert (await app.start_messaging()).status is LifecycleStatus.CONNECTED
            try:
                await app.prepare_peer(c[1], c[3].device_id)
            except (ApplicationContractError, HandshakeError):
                pass
            else:
                raise AssertionError("Restart lost the durable peer stop")
            fresh = await establish(a, b)
            assert fresh != ab
            await exchange(a, b, fresh)


def test_real_tls_three_peer_revocation_isolation():
    assert os.environ.get("M2_PEER_REVOCATION_TLS_FIXTURE") == "1", "Use the isolated peer revocation Compose overlay"
    with TemporaryDirectory(prefix="m249-peer-") as directory:
        asyncio.run(asyncio.wait_for(exercise(Path(directory)), 150))
