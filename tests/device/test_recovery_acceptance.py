"""Restart with only the original vault, independent unlock inputs and encrypted backup."""

import asyncio
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from multiprocessing import get_context
import os
from threading import Barrier
from uuid import uuid4

import pytest

from client.application.context import ContextStamp
from client.device import archive
from client.device.archive_keys import open_archive
from client.device.backup_provider import DeviceBackupSecurityProvider
from client.domain.context import AccountScope
from client.integrations.device_keys import DeviceKeyAccess
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.backup import BackupManager
from client.recovery.errors import MessageConflictError
from client.recovery.models import AccountContext, RecoveryRequestStatus
from client.recovery.recovery import RecoveryManager
from client.storage.archives import ArchiveRepository, maintain_archives
from client.storage.messages import MessageRepository
from tests.device.recovery_contract import packets
from tests.device.test_recovery_authorization import Denied, pair, repository
from tests.device.test_key_transfer import start, state


def with_history(repo, access, ctx, secret, create):
    grant = open_archive(access, ctx, secret, "create" if create else "enable", lambda: access.is_unlocked(ctx))
    maintain_archives(repo.database, ctx, initialize=True)
    return replace(repo, archive=ArchiveRepository(repo.database, grant, lambda *_: True))


async def _restart(root, packets, unlock, history, mode):
    scope = AccountScope("https://chat.test", packets[0]["recipient_id"])
    ctx = ContextStamp(scope, uuid4(), packets[0]["recipient_device_id"])
    account = AccountContext(scope.account_id, ctx.device_id)
    path = root / ("missing" if mode == "missing" else "vault")
    path.mkdir(mode=0o700, exist_ok=True)
    access = DeviceKeyAccess(path)
    access.unlock(ctx, unlock)
    keys = DeviceBackupSecurityProvider(access, authorized=access.is_unlocked)
    storage = LocalFileBackupStorage(root / "snapshots")
    repo = repository(root / (mode + ".db"), scope)
    if mode == "create":
        material = await access.provision(scope, "existing")
        await access.bind_device(material, ctx.device_id)
        await keys.provision(ctx)
    if mode in ("wrong", "missing"):
        assert await keys.restore_keys(ctx) is None
        assert not repo.snapshot_messages(account.account_id)
        return
    assert (await access.load_identity(scope)).device_id == ctx.device_id
    repo = with_history(repo, access, ctx, history, mode == "create")
    messages = MessageRepository(repo.database, scope)
    if mode == "create":
        for packet in packets:
            msg = messages.save_message(packet)
            repo.archive.save(msg, archive._received(repo.archive.grant, msg, b"private-text"))
        manager = BackupManager(repo, storage, key_provider=await keys.backup_keys(ctx))
        manager.create_backup(account, "data.enc")
        return
    manager = RecoveryManager(repo, storage, key_provider=await keys.restore_keys(ctx))
    if mode == "conflict":
        messages.save_message(dict(packets[-1], signature=packets[0]["signature"]))
        with pytest.raises(MessageConflictError):
            manager.restore_backup(account, "data.enc")
        assert len(repo.snapshot_messages(account.account_id)) == 1
        assert repo.archive.read(packets[0]["id"]) is None
        return
    assert manager.restore_backup(account, "data.enc", dry_run=True).inserted == len(packets)
    assert not repo.snapshot_messages(account.account_id)
    assert manager.restore_backup(account, "data.enc").inserted == len(packets)
    assert manager.restore_backup(account, "data.enc").skipped == len(packets)
    for packet in packets:
        kind, _, value, msg = repo.archive.read(packet["id"])
        assert (kind, value) == ("received", b"private-text")
        assert msg.to_message_out() == packet
    with closing(repo.database.connect()) as db:
        assert not db.execute("SELECT 1 FROM outbox").fetchone()


def _child(*args):
    asyncio.run(_restart(*args))


def test_vault_only_restart(vault_root, packets):
    unlock, history = os.urandom(32), os.urandom(32)
    for mode in ("create", "missing", "wrong", "conflict", "restore"):
        with ProcessPoolExecutor(max_workers=1, mp_context=get_context("spawn")) as worker:
            secret = os.urandom(32) if mode == "wrong" else unlock
            worker.submit(_child, vault_root, packets, secret, history, mode).result(timeout=90)


def test_consume_race_and_logout(pair, vault_root):
    a, b, _, _ = pair
    repo = repository(vault_root / "target.db", a.ctx.scope)
    f = start(a, b, repo, a.manager, "one.enc")
    f.target.accept(f.delivery)
    barrier = Barrier(2)

    def restore():
        barrier.wait(timeout=10)
        try:
            return f.target.restore().status
        except Denied:
            return None

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert set(workers.map(lambda _: restore(), range(2))) == {None, RecoveryRequestStatus.COMPLETED}
    assert state(f) == "consumed"
    assert len(repo.snapshot_messages(b.account.account_id)) == 2
    pending = start(a, b, repo, a.manager, "one.enc")
    pending.target.accept(pending.delivery)
    b.access.clear()
    with pytest.raises(Denied):
        pending.target.restore()
    assert state(pending) == "failed" and pending.target._keys.slot is None
