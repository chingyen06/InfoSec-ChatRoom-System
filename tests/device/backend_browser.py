"""Real BrowserApplication operations with scoped providers and a disposable server."""

import asyncio
import secrets
from contextlib import AsyncExitStack
from uuid import uuid4

import pytest

from client.application.auth import AuthService
from client.application.browser import BrowserApplication
from client.application.device_initialization import DeviceInitStatus
from client.application.handshake_events import HandshakeFailure
from client.application.handshakes import HandshakeError
from client.application.lifecycle import ContentStatus, LifecycleStatus
from client.application.messaging_events import PlaintextReceived
from client.config import ClientSettings
from client.device.identity import device_fingerprints
from client.device.integration import DeviceIntegration
from client.device.secure import SecureDeviceProvider
from client.device.trust import Fingerprints
from client.device.trust_resolver import TrustResolver
from client.device.trust_store import TrustStore
from client.domain.context import AccountScope
from tests.device.backend_auth import run_backend


class BrowserDevice:
    async def start(self, url, server_id, root, cleanup, user, password):
        directory = root / uuid4().hex
        directory.mkdir(mode=0o700)
        self.settings = ClientSettings.from_env({}, rest_url=url, data_dir=str(directory))
        self.user = user
        self.scope = AccountScope(url, user.id)
        secret = secrets.token_bytes(32)
        self.keys = SecureDeviceProvider(directory, lambda _: secret)
        material = await self.keys.provision(self.scope, "browser")
        self.evidence = Fingerprints(*device_fingerprints(self.scope, material))
        self.store = TrustStore(directory, self.scope, lambda _: secret)
        await self.store.initialize()
        await self.open(server_id, cleanup, password)

    async def open(self, server_id, cleanup, password):
        integration = DeviceIntegration(self.keys, TrustResolver(self.store), server_id=server_id)
        self.app = BrowserApplication(self.settings, identity_provider=integration.identity_provider,
                                      security_provider=integration.security_provider,
                                      transport_factory=integration.transport_factory)
        cleanup.push_async_callback(self.app.logout)
        login = await self.app.login(self.settings.rest_url, self.user.username, password)
        assert login.context.scope == self.scope
        initialized = await self.app.initialize_device()
        assert initialized.value.status is DeviceInitStatus.READY
        self.device = initialized.value.device_id
        assert (await self.app.start_messaging()).status is LifecycleStatus.CONNECTED

    async def approve(self, other):
        lookup = await self.app.find_peer(other.user.username)
        candidate = next(item for item in lookup.value.devices if item.device_id == other.device)
        await self.store.approve(candidate, other.evidence)

    async def wait_active(self, sid):
        while True:
            update = (await self.app.chat_updates()).value
            if any(item.session_id == sid and item.state == "active" for item in update.sessions):
                return
            await asyncio.sleep(0.02)


async def exercise(endpoint, server_id, root):
    url = f"http://{endpoint}"
    accounts = AuthService(ClientSettings.from_env({}, rest_url=url, data_dir=str(root)))
    first, second = secrets.token_hex(16), secrets.token_hex(16)
    alice = await accounts.register("u" + uuid4().hex[:12], first)
    bob = await accounts.register("u" + uuid4().hex[:12], second)
    async with AsyncExitStack() as cleanup:
        a, b, other = BrowserDevice(), BrowserDevice(), BrowserDevice()
        await a.start(url, server_id, root, cleanup, alice, first)
        await b.start(url, server_id, root, cleanup, bob, second)
        await other.start(url, server_id, root, cleanup, bob, second)
        assert b.device != other.device
        assert {item.device_id for item in (await b.app.own_devices()).value} == {b.device, other.device}
        await a.approve(b)
        await b.approve(a)
        with pytest.raises(HandshakeError) as rejected:
            await a.app.prepare_peer(bob.username, other.device)
        assert rejected.value.reason is HandshakeFailure.UNTRUSTED
        await b.app.prepare_peer(alice.username, a.device)
        sid = (await a.app.start_handshake(bob.username, b.device)).session.session_id
        await asyncio.gather(a.wait_active(sid), b.wait_active(sid))
        payload = secrets.token_hex(24)
        await a.app.chat_send(local_id=str(uuid4()), session_id=sid, peer_user_id=bob.id,
                              peer_device_id=b.device, text=payload)
        while True:
            received = [event for event in (await b.app.messaging_events()).events
                        if isinstance(event, PlaintextReceived)]
            if received:
                break
            await asyncio.sleep(0.02)
        message, = received
        assert message.plaintext == payload.encode()
        assert not any(isinstance(event, PlaintextReceived) for event in (await other.app.messaging_events()).events)
        assert (await other.app.refresh_recent_history(alice.id, device_id=other.device)).value.fetched == 0
        previous = b.device
        await b.app.logout()
        await b.open(server_id, cleanup, second)
        assert b.device == previous
        assert not (await b.app.chat_updates()).value.sessions
        history = await b.app.refresh_recent_history(alice.id, device_id=b.device, session_id=sid)
        assert history.value.fetched == history.value.duplicates == 1
        content = (await b.app.local_content(message.unsigned_server_id)).value
        assert content.status is ContentStatus.MISSING_KEYS and content.plaintext is None
        await b.app.login(url, alice.username, first)
        assert (await b.app.initialize_device()).value.status is DeviceInitStatus.IDENTITY_MISSING
        assert (await b.app.start_messaging()).status is LifecycleStatus.IDENTITY_UNAVAILABLE
        assert (await b.app.local_content(message.unsigned_server_id)).value.status is ContentStatus.NOT_FOUND


def test_browser_multi_device_restart_and_login_switch(vault_root):
    run_backend(vault_root, exercise)
