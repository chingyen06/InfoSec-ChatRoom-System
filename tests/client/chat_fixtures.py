"""Offline chat fixture only; never imported by the application or demo."""

import json
from client.application.browser import BrowserApplication
from client.application.events import FrameReceived
from client.application.messaging_events import EncryptedFramePrepared
from client.domain.context import AccountScope
from tests.client import test_handshakes as handshakes
from tests.client.test_auth import FakeRestClient
from tests.client.test_device_initialization import MemoryProvider
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER
from tests.client.test_sender_echo import echo


class EchoWire(handshakes.MemoryWire):
    def __init__(self):
        super().__init__()
        self.attempts = []
        self.echoes = True

    async def send_frame(self, raw):
        data = json.loads(raw)
        message = data["type"] == "message"
        if message:
            self.attempts.append(raw)
        await super().send_frame(raw)
        if message and self.echoes:
            prepared = EncryptedFramePrepared(self.context.stamp, data["data"]["session_id"], BOB, PEER_DEVICE, raw)
            await self.queue.put(FrameReceived(self.context.stamp, echo(prepared)))


class ChatApplication(BrowserApplication):
    def __init__(self, settings, *, backup_security_provider=None):
        self.provider = MemoryProvider(AccountScope(SERVER, ALICE))
        self.approved = {}
        self.security = handshakes.FixtureSecurity(self.provider.e_private, self.approved)
        self.harness = None
        self.wires = []
        super().__init__(settings, client_factory=lambda settings: FakeRestClient(self.rest),
                         identity_provider=self.provider, security_provider=self.security,
                         backup_security_provider=backup_security_provider,
                         transport_factory=self.make_wire)

    async def login(self, server, username, password):
        if self.harness is None:
            self.harness = handshakes.HandshakeServiceTests()
            await self.harness.asyncSetUp()
            await self.harness.a.close()
            material = self.provider.material
            self.harness.approved[(SERVER, ALICE, DEVICE)] = self.provider.e_private.public_key()
            self.harness.devices["alice"][0].update(x25519_public_key=material.x25519_public_key,
                                                    ed25519_public_key=material.ed25519_public_key)
            self.approved.update(self.harness.approved)
            await self.harness.b.prepare_peer("alice", DEVICE)
        return await super().login(server, username, password)

    async def rest(self, method, path, kwargs):
        if path == "/devices":
            return list(self.harness.devices["alice"])
        if path == "/messages":
            return []
        return await self.harness.rest(method, path, kwargs)

    def make_wire(self, settings, *, event_sink):
        wire = EchoWire()
        wire.event_sink = event_sink
        wire.peer = self.harness.wires[1]
        wire.peer.peer = wire
        self.wires.append(wire)
        return wire

    async def peer_send(self, text):
        session = next(session for session in self._messaging.session_snapshots() if session.state == "active")
        frame = await self.harness.b.prepare_message(session_id=session.session_id, peer_user_id=ALICE,
                                                    peer_device_id=DEVICE, plaintext=text.encode())
        await self.harness.b.send_prepared(frame)

    async def logout(self):
        await super().logout()
        if self.harness is not None:
            harness, self.harness = self.harness, None
            await harness.asyncTearDown()
