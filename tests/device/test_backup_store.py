import asyncio
import os
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.context import ContextStamp
from client.device import _backup_container as container
from client.device._files import _directory
from client.device.backup_keys import KeyState, KeyUse, RecoveryKeyError
from client.device.backup_store import BackupKeyStore
from client.device.secure import SecureDeviceProvider
from client.domain.context import AccountScope
from client.protocol.canonical import canonical_json_bytes


@pytest.fixture
def vault(vault_root):
    secret = os.urandom(32)
    scope = AccountScope("https://chat.test", uuid4())
    device = SecureDeviceProvider(vault_root, lambda _: secret)
    material = asyncio.run(device.provision(scope, "test"))
    identity = asyncio.run(device.bind_device(material, uuid4()))
    context = ContextStamp(scope, uuid4(), identity.device_id)

    def open_store(origin=context, value=secret, check=lambda: True, root=vault_root):
        return BackupKeyStore(root, origin, lambda _: value, authorized=check)

    return open_store, _directory(vault_root, scope) / "backup.v1", identity, context, secret


def test_restart_protected_rotation_and_retirement(vault):
    open_store, path, identity, _, secret = vault
    original = path.with_name("keys.v1").read_bytes()
    store = open_store()
    with pytest.raises(RecoveryKeyError, match="missing"):
        store.active_id()
    assert not path.exists()
    first = store.create()
    blob = path.read_bytes()
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0
    key = open_store()._key_for(first, KeyUse.ENCRYPT)
    for value in (secret, key, key.hex().encode(), first.encode(), identity.device_id.encode()):
        assert value not in blob
    with pytest.raises(RecoveryKeyError, match="invalid-state"):
        open_store().create()
    assert path.read_bytes() == blob
    second = open_store().rotate(first)
    offset = len(container._PREFIX)
    current = path.read_bytes()
    assert blob[offset:offset + 16] != current[offset:offset + 16]
    assert blob[offset + 16:offset + 28] != current[offset + 16:offset + 28]
    assert store.active_id() == second
    assert store._key_for(first, KeyUse.DECRYPT) == key
    with pytest.raises(RecoveryKeyError, match="unauthorized"):
        store._key_for(first, KeyUse.ENCRYPT)
    store.retire(first, KeyState.REVOKED)
    with pytest.raises(RecoveryKeyError, match="revoked"):
        open_store()._key_for(first, KeyUse.DECRYPT)
    assert path.with_name("keys.v1").read_bytes() == original


def test_missing_lock_wrong_secret_or_context_never_replace_keys(vault):
    open_store, path, _, context, _ = vault
    active = open_store().create()
    original = path.read_bytes()
    for denied in (open_store(value=None), open_store(value=os.urandom(32)), open_store(check=lambda: False),
                   open_store(replace(context, device_id=uuid4())),
                   open_store(replace(context, scope=replace(context.scope, server_url="https://other.test"))),
                   open_store(root=path.parent / "..")):
        with pytest.raises(RecoveryKeyError):
            denied.rotate(active)
    assert path.read_bytes() == original
    path.unlink()
    with pytest.raises(RecoveryKeyError, match="missing"):
        open_store()._key_for(active, KeyUse.DECRYPT)
    assert not path.exists()


def test_tampering_and_binding(vault):
    open_store, path, identity, _, secret = vault
    open_store().create()
    blob = path.read_bytes()
    offset = len(container._PREFIX)
    for i in (0, offset - 1, offset, offset + 16, offset + 28, -1):
        changed = bytearray(blob)
        changed[i] ^= 1
        with pytest.raises(RecoveryKeyError, match="corrupt"):
            container._open(bytes(changed), identity, secret)
    for other in (replace(identity, scope=replace(identity.scope, server_url="https://other.test")),
                  replace(identity, scope=replace(identity.scope, account_id=uuid4())),
                  replace(identity, device_id=uuid4()), replace(identity, x25519_key_ref="other")):
        with pytest.raises(RecoveryKeyError, match="corrupt"):
            container._open(blob, other, secret)
    for invalid in (blob[:-1], bytes(container._LIMIT + 1), b""):
        path.write_bytes(invalid)
        with pytest.raises(RecoveryKeyError, match="corrupt"):
            open_store().create()
        assert path.read_bytes() == invalid


def test_reject_duplicate_or_noncanonical_authenticated_records(vault):
    _, _, identity, _, _ = vault
    row = {"id": "0" * 32, "material": "a1" * 32, "state": "active"}
    for rows in ([], [row, row], [dict(row, state="revoked")], [dict(row, extra=True)],
                 [row, dict(row, id="1" * 32, state="decrypt-only")],
                 [row, dict(row, id="1" * 32, material="a2" * 32)], [row] * (container._MAX_KEYS + 1)):
        with pytest.raises((RecoveryKeyError, ValueError)):
            container._decode(identity, canonical_json_bytes({"keys": rows}))


def test_concurrent_create_and_rotation_have_one_winner(vault):
    open_store, _, _, _, _ = vault

    def attempt(old):
        try:
            return open_store().create() if old is None else open_store().rotate(old)
        except RecoveryKeyError as error:
            assert str(error) == "invalid-state"
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        first, = filter(None, pool.map(attempt, (None, None)))
        second, = filter(None, pool.map(attempt, (first, first)))
    assert open_store().active_id() == second


def test_failed_replace_and_grant_loss_preserve_vault(vault, monkeypatch):
    open_store, path, _, _, _ = vault
    first = open_store().create()
    original = path.read_bytes()

    def fail(*args):
        raise OSError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", fail)
        with pytest.raises(RecoveryKeyError):
            open_store().rotate(first)
    assert path.read_bytes() == original
    store = open_store(check=lambda: not any(path.parent.glob(".pending-*")))
    with pytest.raises(RecoveryKeyError, match="unauthorized"):
        store.rotate(first)
    assert path.read_bytes() == original
    assert not list(path.parent.glob(".pending-*"))


def test_linked_storage_is_rejected(vault):
    open_store, path, _, _, _ = vault
    target = path.with_name("keys.v1")
    before = target.read_bytes()
    os.link(target, path)
    with pytest.raises(RecoveryKeyError):
        open_store().create()
    path.unlink()
    if os.name == "posix":
        path.symlink_to(target)
        with pytest.raises(RecoveryKeyError):
            open_store().create()
    assert target.read_bytes() == before
