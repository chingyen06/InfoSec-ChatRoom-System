import asyncio
import os
from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.identity import DeviceIdentity
from client.crypto.key_manager import deserialize_ed25519_public_key
from client.crypto.serialization import decode_base64
from client.crypto.signature import verify_signature
from client.device import _possession as possession
from client.device._possession import DeviceChallenge, InvalidChallenge, PendingDeviceProof
from client.device.identity import DeviceError
from client.device.secure import LockedKeys, RevokedKeys, SecureDeviceProvider
from client.domain.context import AccountScope
from client.protocol.constants import HANDSHAKE_INIT_DOMAIN, SIGNATURE_DOMAIN


@pytest.fixture
def device(vault_root, monkeypatch):
    monkeypatch.setattr(possession, "time", lambda: 1000)
    scope = AccountScope("https://chat.test", uuid4())
    secret = os.urandom(32)
    provider = SecureDeviceProvider(vault_root, lambda _: secret)
    material = asyncio.run(provider.provision(scope, "test"))
    identity = asyncio.run(provider.bind_device(material, str(uuid4())))
    challenge = DeviceChallenge(scope, identity.device_id, str(uuid4()), os.urandom(32), 1000, 1060,
                                "srv", str(uuid4()))
    public = deserialize_ed25519_public_key(decode_base64(material.ed25519_public_key))
    return provider, identity, challenge, public


def sign(provider, identity, challenge):
    return asyncio.run(provider.sign_device_challenge(identity, challenge.encode(),
                                                      connection_id=challenge.connection_id, server_id="srv"))


def test_local_verifier_and_secure_provider_round_trip(device):
    provider, identity, challenge, public = device
    connection = challenge.connection_id
    # Pin the locally provisioned public key independently of the submitted proof.
    pins = {(identity.scope, identity.scope.account_id, identity.device_id): public}
    verifier = PendingDeviceProof(identity.scope, identity.device_id, connection, lambda *key: pins.get(key),
                                  server_id="srv")
    raw = verifier.challenge_bytes
    signature = asyncio.run(provider.sign_device_challenge(identity, raw, connection_id=connection, server_id="srv"))
    assert type(signature) is bytes and len(signature) == 64
    assert identity.x25519_key_ref.encode() not in raw
    assert identity.ed25519_key_ref.encode() not in raw
    assert verifier.consume(signature, connection_id=connection)
    assert not verifier.consume(signature, connection_id=connection)


def test_secure_provider_only_signs_bound_challenge(device, vault_root):
    provider, identity, challenge, public = device
    signature = sign(provider, identity, challenge)
    assert verify_signature(public, challenge.signing_input(), signature)
    for prefix in (b"", HANDSHAKE_INIT_DOMAIN, SIGNATURE_DOMAIN):
        assert not verify_signature(public, prefix + challenge.encode(), signature)
    with pytest.raises(DeviceError):
        sign(provider, replace(identity, ed25519_key_ref="other"), challenge)
    with pytest.raises(LockedKeys):
        sign(SecureDeviceProvider(vault_root, lambda _: None), identity, challenge)
    asyncio.run(provider.revoke(identity))
    with pytest.raises(RevokedKeys):
        sign(provider, identity, challenge)


def test_expiry_during_unlock(device, monkeypatch):
    provider, identity, challenge, _ = device
    unlock = provider._unlock

    def slow_unlock(scope):
        monkeypatch.setattr(possession, "time", lambda: challenge.expires_at)
        return unlock(scope)

    monkeypatch.setattr(provider, "_unlock", slow_unlock)
    with pytest.raises(InvalidChallenge):
        sign(provider, identity, challenge)


def test_refuse_unbound_device(vault_root, monkeypatch):
    monkeypatch.setattr(possession, "time", lambda: 1000)
    secret = os.urandom(32)
    provider = SecureDeviceProvider(vault_root, lambda _: secret)
    scope = AccountScope("https://chat.test", uuid4())
    material = asyncio.run(provider.provision(scope, "test"))
    identity = DeviceIdentity(scope, uuid4(), material.x25519_key_ref, material.ed25519_key_ref)
    challenge = DeviceChallenge(scope, identity.device_id, str(uuid4()), os.urandom(32), 1000, 1060,
                                "srv", str(uuid4()))
    with pytest.raises(DeviceError):
        sign(provider, identity, challenge)


def test_mismatch_rejected_before_unlock(device, monkeypatch):
    provider, identity, challenge, _ = device
    monkeypatch.setattr(provider, "_unlock", lambda _: pytest.fail("unexpected unlock"))
    scope = identity.scope
    for other in (replace(challenge, server_id="foreign"),
                  replace(challenge, scope=replace(scope, account_id=uuid4())),
                  replace(challenge, device_id=str(uuid4())), replace(challenge, connection_id=str(uuid4()))):
        with pytest.raises(InvalidChallenge):
            asyncio.run(provider.sign_device_challenge(identity, other.encode(),
                                                       connection_id=challenge.connection_id, server_id="srv"))
