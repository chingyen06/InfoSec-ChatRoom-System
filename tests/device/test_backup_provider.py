import asyncio
import json
import os
from dataclasses import replace
from threading import Event
from uuid import UUID, uuid4

import pytest

from client.application.context import ContextStamp
from client.device import _backup_container
from client.device.backup_keys import KeyState, RecoveryKeyError
from client.device.backup_provider import DeviceBackupSecurityProvider
from client.domain.context import AccountScope
from client.integrations.device_keys import DeviceKeyAccess
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.adapters.sqlite_repository import SQLiteMessageRepository
from client.recovery.backup import BackupManager
from client.recovery.errors import AccountScopeError, BackupCryptoError, BackupFormatError, BackupKeyError
from client.recovery.interfaces import BackupKeyProvider
from client.recovery.models import AccountContext, BackupEnvelope, MessageRecord, canonical_json_bytes
from client.recovery.recovery import RecoveryManager
from tests.device.recovery_contract import packets


run = asyncio.run


@pytest.fixture
def session(vault_root, packets):
    scope = AccountScope("https://chat.test", packets[0]["recipient_id"])
    context = ContextStamp(scope, uuid4(), packets[0]["recipient_device_id"])
    access = DeviceKeyAccess(vault_root)
    secret = os.urandom(32)
    access.unlock(context, secret)
    material = run(access.provision(scope, "test"))
    identity = run(access.bind_device(material, context.device_id))
    blocked = Event()
    security = DeviceBackupSecurityProvider(access, authorized=lambda c: c == context and not blocked.is_set())
    return security, access, context, secret, identity, blocked


def test_provision_only_on_explicit_request_and_recheck_grant(session, vault_root):
    security, access, context, secret, identity, blocked = session
    owner = UUID(context.scope.account_id)
    assert run(security.backup_keys(context)) is None
    assert run(security.restore_keys(context)) is None
    assert not list(vault_root.rglob("backup.v1"))
    for other in (replace(context, device_id=None), replace(context, login_id=uuid4()),
                  replace(context, scope=replace(context.scope, server_url="https://other.test")),
                  replace(context, device_id=uuid4())):
        assert run(security.backup_keys(other)) is None
        with pytest.raises(RecoveryKeyError):
            run(security.provision(other))
    ref = run(security.provision(context))
    provider = run(security.backup_keys(context))
    assert isinstance(provider, BackupKeyProvider)
    assert provider.get_active_key_id(owner) == ref
    for wrong in (str(owner), uuid4(), None):
        with pytest.raises(BackupKeyError):
            provider.get_backup_key(wrong, ref)
    with pytest.raises(BackupKeyError):
        provider.get_backup_key(owner, "unknown")
    blocked.set()
    assert run(security.backup_keys(context)) is None
    with pytest.raises(BackupKeyError):
        provider.get_active_key_id(owner)
    blocked.clear()
    access.clear()
    access.unlock(context, secret)
    with pytest.raises(BackupKeyError):
        provider.get_backup_key(owner, ref)
    resumed = run(security.backup_keys(context))
    run(access.provider_for(context).suspend(identity))
    with pytest.raises(BackupKeyError):
        resumed.get_backup_key(owner, ref)
    run(access.provider_for(context).revoke(identity))
    assert run(security.backup_keys(context)) is None
    assert run(security.restore_keys(context)) is None


def test_logout_during_lookup_does_not_release_key(session, monkeypatch):
    security, access, context, secret, _, _ = session
    ref = run(security.provision(context))
    provider = run(security.backup_keys(context))
    original = _backup_container._open

    def during_load(*args):
        keys = original(*args)
        access.clear()
        access.unlock(context, secret)
        return keys

    monkeypatch.setattr(_backup_container, "_open", during_load)
    with pytest.raises(BackupKeyError):
        provider.get_backup_key(UUID(context.scope.account_id), ref)


def test_official_managers_enforce_scope_intent_rotation_and_revocation(session, packets, vault_root):
    security, _, context, _, _, _ = session
    account = AccountContext(context.scope.account_id, context.device_id)
    storage = LocalFileBackupStorage(vault_root / "backups")
    ref = run(security.provision(context))
    writer = run(security.backup_keys(context))
    record = MessageRecord.from_message_out(packets[0])
    with SQLiteMessageRepository() as source:
        source.save_messages(account.account_id, [record])
        backup = BackupManager(source, storage, key_provider=writer)
        with pytest.raises(BackupKeyError):
            backup.create_backup(replace(account, device_id=str(uuid4())), "wrong.enc")
        backup.create_backup(account, "history.enc")
        blob = storage.read_bytes("history.enc")
        header = BackupEnvelope.from_bytes(blob).header
        assert header.format_version == 2 and len(header.scope_id) == 64
        assert ref == header.key_id and b"private-text" not in blob
        assert context.scope.server_url.encode() not in blob
        run(security.rotate(context, ref))
        with pytest.raises(BackupKeyError):
            writer.check_current()
        reader = run(security.restore_keys(context))
        for provider in (reader, run(security.backup_keys(context))):
            with pytest.raises(BackupKeyError):
                BackupManager(source, storage, key_provider=provider).create_backup(account, "old.enc", key_id=ref)
        assert not storage.exists("old.enc")

    with SQLiteMessageRepository() as target:
        restore = RecoveryManager(target, storage, key_provider=reader)
        preview = restore.restore_backup(account, "history.enc", dry_run=True)
        assert preview.inserted == 1 and not target.snapshot_messages(account.account_id)
        data = json.loads(blob)
        storage.write_atomic("scope.enc", canonical_json_bytes(dict(data, scope_id="0" * 64)))
        with pytest.raises(AccountScopeError):
            restore.restore_backup(account, "scope.enc")
        legacy = dict(data, format_version=1)
        del legacy["scope_id"]
        storage.write_atomic("legacy.enc", canonical_json_bytes(legacy))
        with pytest.raises(AccountScopeError):
            restore.restore_backup(account, "legacy.enc")
        storage.write_atomic("duplicate.enc", b'{"format_version":2,' + blob[1:])
        with pytest.raises(BackupFormatError):
            restore.restore_backup(account, "duplicate.enc")
        storage.write_atomic("changed.enc", canonical_json_bytes(dict(data, backup_id=str(uuid4()))))
        with pytest.raises(BackupCryptoError):
            restore.restore_backup(account, "changed.enc")
        assert not target.snapshot_messages(account.account_id)
        assert restore.restore_backup(account, "history.enc").inserted == 1
        assert restore.restore_backup(account, "history.enc").skipped == 1
        assert target.snapshot_messages(account.account_id)[0].content_equals(record)
        run(security.retire(context, ref, KeyState.REVOKED))
        with pytest.raises(BackupKeyError):
            restore.restore_backup(account, "history.enc")
        with pytest.raises(BackupKeyError):
            run(security.restore_keys(context)).get_backup_key(account.account_id, ref)
