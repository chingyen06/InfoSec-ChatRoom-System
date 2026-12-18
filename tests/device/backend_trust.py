"""Explicit two-client integration test using the isolated backend_auth runner."""

import asyncio
import secrets
from contextlib import AsyncExitStack
from uuid import uuid4

import pytest

from client.application.auth import AuthService
from client.application.device_initialization import DeviceInitializationService, DeviceInitStatus
from client.application.directory import DirectoryService
from client.application.handshake_events import HandshakeFailure
from client.application.handshakes import HandshakeError, HandshakeService
from client.application.messaging_events import HandshakeProgress, PlaintextReceived
from client.config import ClientSettings
from client.device.authentication import authenticate_device
from client.device.identity import device_fingerprints
from client.device.secure import SecureDeviceProvider
from client.device.trust import Fingerprints, TrustState
from client.device.trust_provider import TrustedHandshakeProvider
from client.device.trust_resolver import TrustResolver
from client.device.trust_store import TrustStore
from client.integrations.messaging import MessagingBridgeError
from client.storage import LocalDatabase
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

    async def start(self, endpoint, server_id, root, cleanup):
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
        self.user, self.device = scope.account_id, identity.device_id
        self.store = TrustStore(root, scope, lambda _: secret)
        await self.store.initialize()
        self.directory = DirectoryService(auth, database)
        login = auth.current_session.context

        async def connector(url, **timeouts):
            ws = await connect_websocket(url, **timeouts)
            await authenticate_device(ws, login.stamp, identity, keys, server_id=server_id)
            return ws

        self.service = HandshakeService(
            login, identity, directory=self.directory, transport=WebSocketTransport(config, connector=connector),
            security_provider=TrustedHandshakeProvider(keys, TrustResolver(self.store)),
            is_current=auth.accepts, event_sink=self,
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
        await a.store.deny(b.user, b.device, TrustState.BLOCKED)
        with pytest.raises((HandshakeError, MessagingBridgeError)):
            await a.service.prepare_message(session_id=sid, peer_user_id=b.user,
                                            peer_device_id=b.device, plaintext=b"blocked")


def test_backend_trusted_handshake(vault_root):
    run_backend(vault_root, exercise)
