import asyncio
import os
from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.context import ContextStamp
from client.application.directory import DeviceAvailability, DeviceCandidate
from client.crypto.key_manager import deserialize_ed25519_public_key
from client.crypto.serialization import decode_base64
from client.device.identity import device_fingerprints
from client.device.secure import LockedKeys, SecureDeviceProvider
from client.device.trust import Fingerprints, TrustError, TrustState
from client.device.trust_provider import TrustedHandshakeProvider
from client.device.trust_resolver import TrustResolver
from client.device.trust_store import TrustStore
from client.domain.context import AccountScope
from client.integrations.handshake_security import TrustedKeyCache
from client.protocol import ProtocolError
from client.protocol import messaging_adapter
from tests.device.test_trust import make_peer
from tests.protocol.test_messaging_adapter import Endpoint, connect


class LocalDevice:
    relay = Endpoint.relay
    send = Endpoint.send

    def __init__(self, root):
        self.user, self.device = str(uuid4()), str(uuid4())
        self.peer = dict(peer_user_id=self.user, peer_device_id=self.device)
        self.scope = AccountScope("https://chat.test", self.user)
        self.context = ContextStamp(self.scope, uuid4(), self.device)
        self.now = 0
        self.current = True
        secret = os.urandom(32)
        self.keys = SecureDeviceProvider(root, lambda _: secret)
        material = asyncio.run(self.keys.provision(self.scope, "test"))
        self.identity = asyncio.run(self.keys.bind_device(material, self.device))
        self.candidate = DeviceCandidate(self.device, self.user, material.name, material.x25519_public_key,
                                         material.ed25519_public_key, DeviceAvailability.ACTIVE)
        self.proof = Fingerprints(*device_fingerprints(self.scope, material))
        self.store = TrustStore(root, self.scope, lambda _: secret)
        asyncio.run(self.store.initialize())
        self.trust = TrustResolver(self.store, ttl=10, clock=lambda: self.now)
        self.security = TrustedHandshakeProvider(self.keys, self.trust)
        self.cache = TrustedKeyCache(self.context, is_current=lambda stamp: self.current and stamp == self.context,
                                     ttl=30, clock=lambda: self.now)
        self.api = asyncio.run(self.security.create_adapter(self.identity, self.cache.resolve_key))

    def confirm(self, other):
        key = asyncio.run(self.security.confirm_key(self.scope, other.candidate))
        assert key is not None
        self.cache.install(other.candidate, key)

    def approve(self, other):
        asyncio.run(self.store.approve(other.candidate, other.proof))
        self.confirm(other)


@pytest.fixture
def devices(vault_root):
    a, b = LocalDevice(vault_root), LocalDevice(vault_root)
    try:
        yield a, b
    finally:
        a.api.close()
        b.api.close()


def test_third_trusted_device_cannot_use_bobs_name(devices, vault_root):
    a, b = devices
    c = LocalDevice(vault_root)
    try:
        for device, username in ((a, "alice"), (b, "bob"), (c, "carol")):
            device.candidate = replace(device.candidate, username=username)
        for other in (b, c):
            a.approve(other)
            other.approve(a)
        sid = connect(a, b)
        connect(a, c)
        alias = replace(c.candidate, username="bob")
        assert asyncio.run(a.security.confirm_key(a.scope, alias)) is None
        assert a.cache.resolve_key(a.scope, c.user, c.device) is None
        with pytest.raises(ProtocolError):
            a.api.start_handshake(**c.peer)
        assert b.api.receive_frame(a.send(b, sid=sid)).plaintext == b"private-text"
    finally:
        c.api.close()


def test_independent_approval_and_substitution(devices):
    a, b = devices
    assert asyncio.run(a.security.confirm_key(a.scope, b.candidate)) is None
    # A matching but unauthorised cache entry alone cannot supply trust.
    a.cache.install(b.candidate, deserialize_ed25519_public_key(decode_base64(b.candidate.ed25519_public_key)))
    with pytest.raises(ProtocolError):
        a.api.start_handshake(**b.peer)
    a.approve(b)
    b.approve(a)
    sid = connect(a, b)
    for sender, receiver in ((a, b), (b, a)):
        assert receiver.api.receive_frame(sender.send(receiver, sid=sid)).plaintext == b"private-text"
    delayed = b.send(a, sid=sid)
    other, _ = make_peer()
    substituted = replace(b.candidate, x25519_public_key=other.x25519_public_key)
    assert asyncio.run(a.security.confirm_key(a.scope, substituted)) is None
    assert a.cache.resolve_key(a.scope, b.user, b.device) is None
    assert asyncio.run(a.security.confirm_key(a.scope, b.candidate)) is None
    with pytest.raises(ProtocolError):
        a.api.receive_frame(delayed)
    with pytest.raises(ProtocolError):
        a.send(b, sid=sid)
    conflict = asyncio.run(a.store.lookup(b.user, b.device))
    assert conflict.state is TrustState.KEY_CHANGED
    asyncio.run(a.store.approve(b.candidate, b.proof, revision=conflict.revision))
    a.confirm(b)
    with pytest.raises(ProtocolError):
        a.send(b, sid=sid)
    assert connect(a, b) != sid


def test_lease_expiry_and_denial_retire_sessions(devices):
    a, b = devices
    a.approve(b)
    b.approve(a)
    sid = connect(a, b)
    delayed = b.send(a, sid=sid)
    a.now = 10
    with pytest.raises(ProtocolError):
        a.api.receive_frame(delayed)
    a.confirm(b)
    with pytest.raises(ProtocolError):
        a.send(b, sid=sid)
    new_sid = connect(a, b)
    action = a.api.start_handshake(**b.peer)
    response = b.api.receive_frame(a.relay(action.outgoing_frame))
    delayed = b.send(a, sid=new_sid)
    asyncio.run(a.store.deny(b.user, b.device, TrustState.REVOKED))
    with pytest.raises(ProtocolError):
        a.api.receive_frame(b.relay(response.outgoing_frame))
    with pytest.raises(ProtocolError):
        a.api.receive_frame(delayed)
    with pytest.raises(ProtocolError):
        a.send(b, sid=new_sid)
    assert asyncio.run(a.security.confirm_key(a.scope, b.candidate)) is None


def test_login_cache_and_fresh_adapter(devices, vault_root):
    a, b = devices
    a.approve(b)
    b.approve(a)
    with pytest.raises(TrustError):
        asyncio.run(a.security.create_adapter(b.identity, b.cache.resolve_key))
    locked = TrustedHandshakeProvider(SecureDeviceProvider(vault_root, lambda _: None), a.trust)
    with pytest.raises(LockedKeys):
        asyncio.run(locked.create_adapter(a.identity, a.cache.resolve_key))
    sid = connect(a, b)
    fresh = asyncio.run(a.security.create_adapter(a.identity, a.cache.resolve_key))
    try:
        assert fresh is not a.api
        with pytest.raises(ProtocolError):
            fresh.get_session_info(sid)
    finally:
        fresh.close()
    a.current = False
    with pytest.raises(ProtocolError):
        a.send(b, sid=sid)
    a.current = True
    with pytest.raises(ProtocolError):
        a.send(b, sid=sid)


def test_unrelated_expiry_during_decryption_keeps_authenticated_message(devices, vault_root, monkeypatch):
    a, b = devices
    c = LocalDevice(vault_root)
    try:
        for other in (b, c):
            a.approve(other)
            other.approve(a)
        sid = connect(a, b)
        other_sid = connect(a, c)
        message = b.send(a, sid=sid)
        decrypt = messaging_adapter.decrypt_secure_message

        def expire_other(*args):
            result = decrypt(*args)
            a.cache.remove(c.user, c.device)
            return result

        monkeypatch.setattr(messaging_adapter, "decrypt_secure_message", expire_other)
        assert a.api.receive_frame(message).plaintext == b"private-text"
        with pytest.raises(ProtocolError):
            a.api.receive_frame(message)
        with pytest.raises(ProtocolError):
            a.send(c, sid=other_sid)
        assert b.api.receive_frame(a.send(b, sid=sid)).plaintext == b"private-text"
    finally:
        c.api.close()


def test_trust_expires_during_decryption(devices, monkeypatch):
    a, b = devices
    a.approve(b)
    b.approve(a)
    sid = connect(a, b)
    message = b.send(a, sid=sid)
    decrypt = messaging_adapter.decrypt_secure_message

    def expire_during_operation(*args):
        plaintext = decrypt(*args)
        a.now = 10
        return plaintext

    monkeypatch.setattr(messaging_adapter, "decrypt_secure_message", expire_during_operation)
    with pytest.raises(ProtocolError):
        a.api.receive_frame(message)
    assert a.now == 10
    a.confirm(b)
    with pytest.raises(ProtocolError):
        a.send(b, sid=sid)
