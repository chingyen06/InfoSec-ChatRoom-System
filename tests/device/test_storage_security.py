import asyncio
import os
import subprocess
import traceback
from dataclasses import replace
from uuid import uuid4

import pytest

from client.device._files import _directory, _read, _transaction
from client.device.identity import DeviceError
from client.device.secure import CorruptKeys, LockedKeys, SecureDeviceProvider
from client.domain.context import AccountScope


def test_concurrent_provision_and_bind(vault_root):
    scope = AccountScope("https://chat.test", uuid4())
    secret = os.urandom(32)
    providers = [SecureDeviceProvider(vault_root, lambda _: secret) for _ in range(3)]

    async def compete(operations):
        results = await asyncio.gather(*operations, return_exceptions=True)
        assert sum(isinstance(value, DeviceError) for value in results) == 2
        winner, = [value for value in results if not isinstance(value, Exception)]
        return winner

    material = asyncio.run(compete([p.provision(scope, str(i)) for i, p in enumerate(providers)]))
    identity = asyncio.run(compete([p.bind_device(material, str(uuid4())) for p in providers]))
    assert asyncio.run(providers[0].load_identity(scope)) == identity
    assert asyncio.run(providers[1].load_material(scope)) == material


def test_cross_scope_copy_and_unlock_failure(vault_root, caplog):
    scope = AccountScope("https://chat.test", uuid4())
    secret = os.urandom(32)
    provider = SecureDeviceProvider(vault_root, lambda _: secret)
    asyncio.run(provider.provision(scope, "test"))
    blob = (_directory(vault_root, scope) / "keys.v1").read_bytes()
    for other in (replace(scope, account_id=uuid4()), replace(scope, server_url="https://other.test")):
        assert asyncio.run(provider.load_material(other)) is None
        asyncio.run(provider.provision(other, "other"))
        (_directory(vault_root, other) / "keys.v1").write_bytes(blob)
        with pytest.raises(CorruptKeys):
            asyncio.run(provider.load_material(other))

    def unavailable(_):
        raise ValueError(secret.hex())

    locked = SecureDeviceProvider(vault_root, unavailable)
    with pytest.raises(LockedKeys) as failure:
        asyncio.run(locked.load_material(scope))
    output = "".join(traceback.format_exception(failure.value)) + repr(locked) + caplog.text
    assert secret.hex() not in output


def test_permission_change_rejected(vault_root):
    scope = AccountScope("https://chat.test", uuid4())
    with _transaction(vault_root, scope, create=True) as path:
        path.write_bytes(os.urandom(32))
        if os.name == "nt":
            subprocess.run(["icacls", str(path), "/grant", "*S-1-1-0:R"], check=True, capture_output=True)
        else:
            path.chmod(0o644)
        with pytest.raises(DeviceError):
            _read(path)
