from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from client.crypto import key_manager
from client.device.identity import DeviceError
from client.device.memory import MemoryDeviceStore
from client.domain.context import AccountScope


def test_concurrent_provision_has_one_winner():
    store = MemoryDeviceStore()
    scope = AccountScope("https://chat.test", uuid4())

    def attempt(index):
        try:
            return store.provision(scope, str(index))
        except DeviceError:
            return None

    with ThreadPoolExecutor(max_workers=8) as pool:
        winners = list(filter(None, pool.map(attempt, range(16))))
    assert len(winners) == 1
    record = store._records[scope]
    assert record.material == winners[0]
    assert isinstance(record.x_key, X25519PrivateKey)
    assert isinstance(record.e_key, Ed25519PrivateKey)
    record.check(scope)
    assert record.material.x25519_key_ref != record.material.ed25519_key_ref
    assert record.material.x25519_key_ref not in repr(record) + repr(record.material)


@pytest.mark.parametrize("failure", ["exception", "mismatch"])
def test_failed_generation_leaves_no_record(monkeypatch, failure):
    store = MemoryDeviceStore()
    scope = AccountScope("https://chat.test", uuid4())
    generate = key_manager.generate_ed25519_keypair

    def broken():
        if failure == "exception":
            raise RuntimeError("sensitive detail")
        return generate()[0], generate()[1]

    with monkeypatch.context() as patch:
        patch.setattr(key_manager, "generate_ed25519_keypair", broken)
        with pytest.raises(DeviceError) as error:
            store.provision(scope, "test")
        assert "sensitive detail" not in str(error.value)
        assert scope not in store._records
    assert store.provision(scope, "retry").scope == scope
