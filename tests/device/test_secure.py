import asyncio
import os
from dataclasses import replace
from uuid import uuid4

import pytest

from client.device._files import _directory
from client.device.identity import DeviceError
from client.device.secure import CorruptKeys, LockedKeys, MissingKeys, RevokedKeys, SecureDeviceProvider
from client.domain.context import AccountScope
from client.protocol.messaging_adapter import MessagingAdapter


@pytest.fixture
def scope():
    return AccountScope("https://chat.test", uuid4())


def run(coro):
    return asyncio.run(coro)


def test_restart_binding_and_revocation(vault_root, scope):
    secret = os.urandom(32)
    provider = SecureDeviceProvider(vault_root, lambda _: secret)
    assert run(provider.load_identity(scope)) is None
    assert run(provider.load_material(scope)) is None
    material = run(provider.provision(scope, "test"))
    path = _directory(vault_root, scope) / "keys.v1"
    initial = path.read_bytes()
    assert run(provider.load_identity(scope)) is None
    device = str(uuid4())
    identity = run(provider.bind_device(material, device))
    bound = path.read_bytes()
    assert bound != initial
    restarted = SecureDeviceProvider(vault_root, lambda _: secret)
    assert run(restarted.load_identity(scope)) == identity
    assert run(restarted.load_material(scope)) == material
    assert run(restarted.bind_device(material, device.upper())) == identity
    assert path.read_bytes() == bound
    with pytest.raises(DeviceError):
        run(restarted.bind_device(material, str(uuid4())))
    with pytest.raises(DeviceError):
        run(restarted.bind_device(replace(material, name="changed"), device))
    with pytest.raises(DeviceError):
        run(restarted.create_adapter(replace(identity, device_id=str(uuid4())), lambda *_: None))
    first = run(restarted.create_adapter(identity, lambda *_: None))
    second = run(restarted.create_adapter(identity, lambda *_: None))
    assert isinstance(first, MessagingAdapter) and first is not second
    run(restarted.revoke(identity))
    tombstone = path.read_bytes()
    run(provider.revoke(identity))
    assert path.read_bytes() == tombstone
    with pytest.raises(RevokedKeys):
        run(provider.load_identity(scope))
    with pytest.raises(RevokedKeys):
        run(provider.create_adapter(identity, lambda *_: None))
    with pytest.raises(RevokedKeys):
        run(provider.bind_device(material, device))
    with pytest.raises(DeviceError):
        run(provider.provision(scope, "replacement"))


def test_missing_locked_and_corrupt(vault_root, scope):
    secret = os.urandom(32)
    locked = SecureDeviceProvider(vault_root, lambda _: None)
    with pytest.raises(LockedKeys):
        run(locked.provision(scope, "test"))
    assert not list(vault_root.iterdir())
    provider = SecureDeviceProvider(vault_root, lambda _: secret)
    run(provider.provision(scope, "test"))
    with pytest.raises(LockedKeys):
        run(locked.load_material(scope))
    with pytest.raises(LockedKeys):
        run(SecureDeviceProvider(vault_root, lambda _: os.urandom(32)).load_identity(scope))
    path = _directory(vault_root, scope) / "keys.v1"
    path.write_bytes(path.read_bytes()[:20])
    with pytest.raises(CorruptKeys):
        run(provider.load_identity(scope))
    with pytest.raises(DeviceError):
        run(provider.provision(scope, "replacement"))
    path.unlink()
    with pytest.raises(MissingKeys):
        run(provider.load_material(scope))
    with pytest.raises(DeviceError):
        run(provider.provision(scope, "replacement"))
