"""Explicit two-client integration test using the isolated backend_auth runner."""

import asyncio
import secrets
from contextlib import AsyncExitStack
from unittest.mock import patch
from uuid import uuid4

import pytest

from client.application.auth import AuthService
from client.application.context import ApplicationContractError
from client.application.device_initialization import DeviceInitializationService, DeviceInitStatus
from client.application.directory import DirectoryService
from client.application.handshake_events import HandshakeFailure
from client.application.handshakes import HandshakeError, HandshakeService
from client.application.lifecycle import ContentStatus, LifecycleStatus, MessagingLifecycle
from client.application.messaging_events import HandshakeProgress, PlaintextReceived
from client.application.outbox import SendStatus
from client.config import ClientSettings
from client.device.authentication import authenticate_device
from client.device.identity import device_fingerprints
from client.device.secure import RevokedKeys, SecureDeviceProvider
from client.device.trust import Fingerprints, TrustState
from client.device.trust_provider import TrustedHandshakeProvider
from client.device.trust_resolver import TrustResolver
from client.device.trust_store import TrustStore
from client.integrations.messaging import MessagingBridgeError
from client.storage import LocalDatabase
from client.storage.outbox import OutboxRepository
from client.transport.websocket_backend import connect_websocket
from client.transport.websocket_client import WebSocketTransport
from tests.device.backend_auth import run_backend


class Participant:
    def __init__(self):
        self.username = "u" + uuid4().hex[:12]
        self.active = asyncio.Event()
        self.inbox = asyncio.Queue()

    def publish(self, event):
        if isinstance(event, HandshakeProgress) and event.session.state == "active":
            self.active.set()
        if isinstance(event, PlaintextReceived):
            self.inbox.put_nowait(event.plaintext)

    async def start(self, endpoint, server_id, root, cleanup, *, lifecycle=False):
        config = ClientSettings.from_env({}, rest_url=f"http://{endpoint}", data_dir=str(root))
        auth = AuthService(config)
        cleanup.callback(auth.logout)
        password = secrets.token_hex(16)
        await auth.register(self.username, password)
        session = await auth.login(self.username, password)
        scope = session.context.scope
        secret = secrets.token_bytes(32)
        keys = SecureDeviceProvider(root, lambda _: secret)
        material = await keys.provision(scope, "test")
        self.evidence = Fingerprints(*device_fingerprints(scope, material))
        database = LocalDatabase(root / (self.username + ".sqlite3"))
        initialized = await DeviceInitializationService(auth, database, keys).initialize()
        assert initialized.value.status is DeviceInitStatus.READY
        identity = await keys.load_identity(scope)
        self.keys, self.identity, self.config = keys, identity, config
        self.outbox = OutboxRepository(database, scope)
        self.user, self.device = scope.account_id, identity.device_id
        self.store = TrustStore(root, scope, lambda _: secret)
        await self.store.initialize()
        self.directory = DirectoryService(auth, database)
        login = auth.current_session.context

        async def connector(url, **timeouts):
            ws = await connect_websocket(url, **timeouts)
            await authenticate_device(ws, login.stamp, identity, keys, server_id=server_id)
            return ws

        if lifecycle:
            self.runtime = MessagingLifecycle(
                auth, database, self.directory, identity_provider=keys,
                security_provider=TrustedHandshakeProvider(keys, TrustResolver(self.store)),
                transport_factory=lambda settings, **kw: WebSocketTransport(settings, connector=connector, **kw),
            )
            cleanup.push_async_callback(self.runtime.close)
            assert (await self.runtime.start(config)).status is LifecycleStatus.CONNECTED
            return

        self.auth, self.connector = auth, connector
        await self.connect(cleanup)

    async def connect(self, cleanup):
        self.active.clear()
        self.service = HandshakeService(
            self.auth.current_session.context, self.identity, directory=self.directory,
            transport=WebSocketTransport(self.config, connector=self.connector),
            security_provider=TrustedHandshakeProvider(self.keys, TrustResolver(self.store)),
            is_current=self.auth.accepts, event_sink=self,
        )
        cleanup.push_async_callback(self.service.close)
        await self.service.connect()

    async def approve(self, peer):
        result = await self.directory.check_peer_device(peer.username, peer.device)
        candidate = result.value.candidate
        assert (candidate.user_id, candidate.device_id) == (peer.user, peer.device)
        # The peer's local provider supplies evidence separately from the server lookup.
        await self.store.approve(candidate, peer.evidence)


async def exercise(endpoint, server_id, root):
    async with AsyncExitStack() as cleanup:
        a, b = Participant(), Participant()
        for local in (a, b):
            await local.start(endpoint, server_id, root, cleanup)
        with pytest.raises(HandshakeError) as failure:
            await a.service.start_handshake(b.username, b.device)
        assert failure.value.reason is HandshakeFailure.UNTRUSTED
        await a.approve(b)
        await b.approve(a)
        await b.service.prepare_peer(a.username, a.device)
        sid = (await a.service.start_handshake(b.username, b.device)).session.session_id
        await asyncio.gather(a.active.wait(), b.active.wait())
        for sender, receiver in ((a, b), (b, a)):
            payload = secrets.token_bytes(32)
            frame = await sender.service.prepare_message(session_id=sid, peer_user_id=receiver.user,
                                                         peer_device_id=receiver.device, plaintext=payload)
            await sender.service.send_prepared(frame)
            assert await receiver.inbox.get() == payload
        unsent = await a.service.prepare_message(session_id=sid, peer_user_id=b.user,
                                                 peer_device_id=b.device, plaintext=b"queued")
        await a.store.deny(b.user, b.device, TrustState.BLOCKED)
        with pytest.raises((HandshakeError, MessagingBridgeError)):
            await a.service.prepare_message(session_id=sid, peer_user_id=b.user,
                                            peer_device_id=b.device, plaintext=b"blocked")
        await a.store.deny(b.user, b.device, TrustState.REVOKED)
        # Pause a real retry after its active-session snapshot, before the cache check.
        snapshot, resume = asyncio.Event(), asyncio.Event()
        get_info = b.service._bridge.get_session_info

        async def pause_retry(session_id):
            info = await get_info(session_id)
            snapshot.set()
            await resume.wait()
            return info

        with patch.object(b.service._bridge, "get_session_info", pause_retry), patch.object(
                b.service._transport, "send_frame", wraps=b.service._transport.send_frame) as write:
            replay = asyncio.create_task(b.service.replay_prepared(frame))
            try:
                await asyncio.wait_for(snapshot.wait(), 5)
                await b.keys.revoke(b.identity)
            finally:
                resume.set()
            with pytest.raises((HandshakeError, MessagingBridgeError)):
                await replay
            write.assert_not_awaited()
        for service, prepared in ((a.service, unsent), (b.service, frame)):
            for send in (service.send_prepared, service.replay_prepared):
                with pytest.raises((HandshakeError, MessagingBridgeError)):
                    await send(prepared)


def test_backend_trusted_handshake(vault_root):
    run_backend(vault_root, exercise)


async def exercise_lifecycle(endpoint, server_id, root):
    async with AsyncExitStack() as cleanup:
        a, b = Participant(), Participant()
        for local in (a, b):
            await local.start(endpoint, server_id, root, cleanup, lifecycle=True)
        await a.approve(b)
        await b.approve(a)
        await b.runtime.prepare_peer(a.username, a.device)
        sid = (await a.runtime.handshake(b.username, b.device)).session.session_id
        for local in (a, b):
            while not any(item.session_id == sid and item.state == "active"
                          for item in local.runtime.session_snapshots()):
                await asyncio.sleep(0.01)
        local_id = str(uuid4())
        payload = secrets.token_bytes(32)
        sent = await a.runtime.send(local_id=local_id, session_id=sid, peer_user_id=b.user,
                                    peer_device_id=b.device, plaintext=payload)
        assert sent.status in (SendStatus.AWAITING_CONFIRMATION, SendStatus.TERMINAL)
        while True:
            received = [event for event in b.runtime.drain_events() if isinstance(event, PlaintextReceived)]
            if received:
                break
            await asyncio.sleep(0.01)
        message_id = received[0].unsigned_server_id
        assert (await b.runtime.local_content(message_id)).value.plaintext == payload
        await b.runtime.invalidate_peer(a.user, a.device)
        await b.store.deny(a.user, a.device, TrustState.REVOKED)
        assert (await b.runtime.local_content(message_id)).value.status is ContentStatus.MISSING_KEYS
        with pytest.raises(ApplicationContractError):
            await b.runtime.handshake(a.username, a.device)
        assert (await a.runtime.revoke_local_device()).status is LifecycleStatus.REVOKED
        await a.keys.revoke(a.identity)
        with pytest.raises(ApplicationContractError):
            await a.runtime.retry_send(local_id)
        assert a.outbox.get(local_id, a.device) is not None
        assert not a.runtime.session_snapshots()
        assert (await a.runtime.start(a.config)).status is LifecycleStatus.REVOKED
        with pytest.raises(RevokedKeys):
            await a.keys.load_identity(a.identity.scope)


def test_backend_revocation_lifecycle(vault_root):
    run_backend(vault_root, exercise_lifecycle)
