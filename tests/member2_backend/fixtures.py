"""Ephemeral test identities and independently approved keys, never production."""

import base64
import json
import uuid
from dataclasses import dataclass

from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial
from client.crypto.key_manager import generate_ed25519_keypair, generate_x25519_keypair, serialize_public_key
from client.protocol.messaging_adapter import MessagingAdapter
from client.transport.websocket_client import WebSocketTransport
from client.transport.websocket_backend import WebSocketFailure


@dataclass(repr=False)
class Profile:
    material: DeviceKeyMaterial
    signing: object
    exchange: object
    identity: DeviceIdentity | None = None


class EphemeralProvider:
    """Provision only from the test setup; initialization never generates keys."""

    def __init__(self, approved):
        self.profiles, self.approved, self.adapters = {}, approved, []

    def provision(self, scope):
        exchange, x_public = generate_x25519_keypair()
        signing, e_public = generate_ed25519_keypair()
        material = DeviceKeyMaterial(scope, "isolated-acceptance", base64.b64encode(serialize_public_key(x_public)).decode(),
                                     base64.b64encode(serialize_public_key(e_public)).decode(),
                                     "ephemeral/x/" + str(uuid.uuid4()), "ephemeral/e/" + str(uuid.uuid4()))
        self.profiles[scope] = Profile(material, signing, exchange)

    async def load_identity(self, scope):
        profile = self.profiles.get(scope)
        return profile.identity if profile else None

    async def load_material(self, scope):
        profile = self.profiles.get(scope)
        return profile.material if profile else None

    async def bind_device(self, material, device_id):
        profile = self.profiles[material.scope]
        if profile.material != material:
            raise ValueError("Fixture material does not match")
        profile.identity = DeviceIdentity(material.scope, device_id, material.x25519_key_ref, material.ed25519_key_ref)
        # Approvals originate from our own generated fixture key, independently
        # of the public-key response that the application later verifies.
        self.approved[(material.scope.server_url, material.scope.account_id, device_id)] = profile.signing.public_key()
        return profile.identity

    async def confirm_key(self, scope, candidate):
        if scope not in self.profiles:
            return None
        return self.approved.get((scope.server_url, candidate.user_id, candidate.device_id))

    async def create_adapter(self, identity, resolve_key):
        profile = self.profiles[identity.scope]
        if identity != profile.identity:
            raise ValueError("Fixture identity does not match")
        adapter = MessagingAdapter(scope=identity.scope, local_device_id=identity.device_id,
                                   signing_private_key=profile.signing, resolve_key=resolve_key)
        self.adapters.append(adapter)
        return adapter


class ObservedTransport(WebSocketTransport):
    """All frames use actual sockets. Faults occur only at the transport edge."""

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.attempts, self.received = [], []
        self.suppress_echo = self.fail_after_write = self.corrupt_signature = False
        self.closed = False

    async def close(self):
        await super().close()
        self.closed = True

    async def send_frame(self, raw):
        frame = json.loads(raw)
        if frame.get("type") == "message":
            self.attempts.append(raw)
            if self.corrupt_signature:
                frame["data"]["signature"] = base64.b64encode(bytes(64)).decode()
                raw = json.dumps(frame)
            await super().send_frame(raw)
            if self.fail_after_write:
                raise WebSocketFailure("send_unknown")
        else:
            await super().send_frame(raw)

    async def receive_frame(self):
        while True:
            event = await super().receive_frame()
            frame = json.loads(event.raw_frame)
            self.received.append(frame)
            if self.suppress_echo and frame.get("type") == "message" and frame["data"].get("sender_device_id") == event.context.device_id:
                continue
            return event
