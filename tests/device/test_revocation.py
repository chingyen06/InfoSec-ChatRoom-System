import asyncio
import json
import multiprocessing
from dataclasses import replace
from threading import Event
from uuid import uuid4

import pytest

from client.application.context import ContextStamp
from client.application.directory import DeviceAvailability
from client.crypto.signature import verify_signature
from client.device.authentication import AuthenticationRejected, authenticate_device
from client.device.identity import DeviceError
from client.device.secure import RevokedKeys, SecureDeviceProvider
from client.device.trust import TrustError, TrustState, candidate_fingerprints
from client.device.trust_resolver import TrustResolver
from client.device.trust_store import TrustStore
from client.protocol import ProtocolError, messaging_adapter
from tests.device.test_authentication import Socket
from tests.device.test_possession_signing import device, sign
from tests.device.test_trust import make_peer
from tests.device.test_trust_provider import devices
from tests.device.test_trust_store import vault
from tests.protocol.test_messaging_adapter import connect


def test_unsigned_hint_and_disconnect_are_not_denials(devices):
    a, b = devices
    a.approve(b)
    b.approve(a)
    sid = connect(a, b)
    record = asyncio.run(a.store.lookup(b.user, b.device))
    for state in (DeviceAvailability.REVOKED, DeviceAvailability.UNKNOWN):
        candidate = replace(b.candidate, availability=state)
        assert asyncio.run(a.security.confirm_key(a.scope, candidate)) is None
        assert a.cache.resolve_key(a.scope, b.user, b.device) is None
        with pytest.raises(ProtocolError):
            a.send(b, sid=sid)
        assert asyncio.run(a.store.lookup(b.user, b.device)) == record
        a.confirm(b)
        sid = connect(a, b)
    asyncio.run(a.store.suspend_peer(b.user, b.device))
    with pytest.raises(ProtocolError):
        a.api.start_handshake(**b.peer)
    with pytest.raises(TrustError):
        asyncio.run(a.store.deny(b.user, b.device, "revoked"))
    a.api.close()
    assert asyncio.run(a.store.lookup(b.user, b.device)) == record
    assert asyncio.run(a.keys.load_identity(a.scope)) == a.identity


def test_revocation_retires_aliases_and_survives_restart(vault, vault_root):
    store, secret, _ = vault
    candidate, proof = make_peer()
    peer = candidate.user_id, candidate.device_id
    other, _ = make_peer()
    alias = replace(other, ed25519_public_key=candidate.ed25519_public_key)
    resolver = TrustResolver(store)
    asyncio.run(store.approve(candidate, proof))
    asyncio.run(store.approve(alias, candidate_fingerprints(alias)))
    assert asyncio.run(resolver.confirm_key(store.scope, alias)) is not None
    restarted = TrustStore(vault_root, store.scope, lambda _: secret)
    revoked = asyncio.run(restarted.deny(*peer, TrustState.REVOKED))
    assert asyncio.run(store.deny(*peer, TrustState.REVOKED)) == revoked
    assert resolver.resolve_key(store.scope, alias.user_id, alias.device_id) is None
    assert asyncio.run(store.lookup(alias.user_id, alias.device_id)).state is TrustState.BLOCKED
    fresh = TrustResolver(restarted)
    assert asyncio.run(fresh.confirm_key(store.scope, candidate)) is None
    assert asyncio.run(fresh.confirm_key(store.scope, alias)) is None
    for field in ("x25519_public_key", "ed25519_public_key", "device_id"):
        new, _ = make_peer()
        reused = replace(new, **{field: getattr(candidate, field)})
        with pytest.raises(TrustError):
            asyncio.run(restarted.approve(reused, candidate_fingerprints(reused)))
    assert asyncio.run(restarted.lookup(*peer)) == revoked


def test_local_revocation_closes_all_uses_and_pending_handshakes(devices, vault_root):
    a, b = devices
    a.approve(b)
    b.approve(a)
    sid = connect(a, b)
    delayed = b.send(a, sid=sid)
    pending = a.api.start_handshake(**b.peer)
    response = b.api.receive_frame(a.relay(pending.outgoing_frame))
    raw = asyncio.run(a.keys.create_adapter(a.identity, a.cache.resolve_key))
    raw.start_handshake(**b.peer)
    second = SecureDeviceProvider(vault_root, a.keys._unlock)
    asyncio.run(second.revoke(a.identity))
    asyncio.run(a.keys.revoke(a.identity))
    assert a.cache.resolve_key(a.scope, b.user, b.device) is None
    assert a.trust.resolve_key(a.scope, b.user, b.device) is None
    for adapter in (raw, a.api._adapter):
        assert adapter._handshake._signing_private_key is None
        assert not adapter._handshake._pending
        with pytest.raises(ProtocolError):
            adapter.start_handshake(**b.peer)
    for frame in (delayed, b.relay(response.outgoing_frame)):
        with pytest.raises(ProtocolError):
            a.api.receive_frame(frame)
    with pytest.raises(ProtocolError):
        a.send(b, sid=sid)
    with pytest.raises(ProtocolError):
        a.api.get_session_info(sid)
    with pytest.raises(RevokedKeys):
        asyncio.run(a.security.create_adapter(a.identity, a.cache.resolve_key))
    assert asyncio.run(a.security.confirm_key(a.scope, b.candidate)) is None
    assert a.trust.resolve_key(a.scope, b.user, b.device) is None
    assert asyncio.run(b.keys.load_identity(b.scope)) == b.identity


def test_failed_revocation_write_retires_live_uses_and_allows_retry(device, monkeypatch):
    provider, identity, _, _ = device
    adapter = asyncio.run(provider.create_adapter(identity, lambda *_: None))

    def interrupted(*args):
        raise OSError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr("client.device.secure._write", interrupted)
        with pytest.raises(DeviceError):
            asyncio.run(provider.revoke(identity))
    assert adapter._handshake._signing_private_key is None
    asyncio.run(provider.revoke(identity))
    with pytest.raises(RevokedKeys):
        asyncio.run(provider.load_identity(identity.scope))


@pytest.mark.parametrize("operation", ["decrypt", "encrypt", "handshake"])
def test_local_revocation_during_crypto(devices, monkeypatch, operation):
    a, b = devices
    a.approve(b)
    b.approve(a)
    sid = connect(a, b)
    message = b.send(a, sid=sid)
    started = Event()
    stopped = a.api._adapter._binding.stopped
    target, name, invoke = {
        "decrypt": (messaging_adapter, "decrypt_secure_message", lambda: a.api.receive_frame(message)),
        "encrypt": (messaging_adapter, "encrypt_secure_message", lambda: a.send(b, sid=sid)),
        "handshake": (a.api._adapter._handshake, "start_handshake", lambda: a.api.start_handshake(**b.peer)),
    }[operation]
    original = getattr(target, name)

    def overlap(*args, **kwargs):
        result = original(*args, **kwargs)
        started.set()
        assert stopped.wait(10)
        return result

    async def race():
        running = asyncio.create_task(asyncio.to_thread(invoke))
        assert await asyncio.to_thread(started.wait, 10)
        await asyncio.wait_for(a.keys.revoke(a.identity), 15)
        with pytest.raises(ProtocolError):
            await running

    monkeypatch.setattr(target, name, overlap)
    asyncio.run(race())
    assert stopped.is_set()
    assert a.api._adapter._handshake._signing_private_key is None


def test_only_historical_verification_survives_revocation(device, vault_root):
    provider, identity, challenge, _ = device
    signature = sign(provider, identity, challenge)
    asyncio.run(provider.revoke(identity))
    restarted = SecureDeviceProvider(vault_root, provider._unlock)
    public = asyncio.run(restarted.load_verification_key(identity.scope, identity.device_id))
    assert verify_signature(public, challenge.signing_input(), signature)
    with pytest.raises(DeviceError):
        asyncio.run(restarted.load_verification_key(identity.scope, str(uuid4())))
    with pytest.raises(RevokedKeys):
        asyncio.run(restarted.load_material(identity.scope))
    with pytest.raises(RevokedKeys):
        sign(restarted, identity, challenge)


@pytest.mark.parametrize("when", ["before_send", "before_ok", "hint"])
def test_revocation_during_authentication(device, monkeypatch, when):
    provider, identity, challenge, _ = device
    context = ContextStamp(identity.scope, uuid4(), identity.device_id)
    frame = {"v": 1, "type": "auth_challenge", "data": json.loads(challenge.encode())}
    result = {"v": 1, "type": "auth_ok", "data": {"device_id": identity.device_id,
                                                 "connection_id": challenge.connection_id}}
    if when == "hint":
        result = {"v": 1, "type": "error", "code": "device_revoked"}
    socket = Socket(json.dumps(frame), json.dumps(result))
    adapter = asyncio.run(provider.create_adapter(identity, lambda *_: None))
    original = provider.sign_device_challenge

    async def sign_then_revoke(*args, **kwargs):
        proof = await original(*args, **kwargs)
        await provider.revoke(identity)
        return proof

    async def send_then_revoke(raw):
        await Socket.send(socket, raw)
        await provider.revoke(identity)

    if when == "before_send":
        monkeypatch.setattr(provider, "sign_device_challenge", sign_then_revoke)
    elif when == "before_ok":
        monkeypatch.setattr(socket, "send", send_then_revoke)
    with pytest.raises(AuthenticationRejected):
        asyncio.run(authenticate_device(socket, context, identity, provider, server_id="srv"))
    assert socket.closed
    assert len(socket.sent) == (0 if when == "before_send" else 1)
    assert adapter._handshake._signing_private_key is None
    if when == "hint":
        assert asyncio.run(provider.load_identity(identity.scope)) == identity


def _revoke_in_worker(root, identity, secret, peer):
    if peer:
        store = TrustStore(root, identity.scope, lambda _: secret)
        asyncio.run(store.deny(*peer, TrustState.REVOKED))
    else:
        asyncio.run(SecureDeviceProvider(root, lambda _: secret).revoke(identity))


@pytest.mark.parametrize("local", [True, False])
def test_other_process_revokes_during_decryption(devices, vault_root, monkeypatch, local):
    a, b = devices
    a.approve(b)
    b.approve(a)
    sid = connect(a, b)
    peer = None if local else (b.user, b.device)
    secret = a.keys._unlock(a.scope)
    worker = multiprocessing.get_context("spawn").Process(
        target=_revoke_in_worker, args=(vault_root, a.identity, secret, peer),
    )
    decrypt = messaging_adapter.decrypt_secure_message

    def revoke_before_delivery(*args):
        message = decrypt(*args)
        worker.start()
        worker.join(20)
        assert worker.exitcode == 0
        return message

    monkeypatch.setattr(messaging_adapter, "decrypt_secure_message", revoke_before_delivery)
    message = b.send(a, sid=sid)
    with pytest.raises(ProtocolError):
        a.api.receive_frame(message)
    assert worker.exitcode == 0
    assert a.cache.resolve_key(a.scope, b.user, b.device) is None
    assert a.trust.resolve_key(a.scope, b.user, b.device) is None
    with pytest.raises(ProtocolError):
        a.send(b, sid=sid)
    assert asyncio.run(a.security.confirm_key(a.scope, b.candidate)) is None
