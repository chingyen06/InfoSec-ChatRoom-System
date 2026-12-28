"""One unusable history copy must never cost the user the rest of a backup, restore or transfer."""

import asyncio
import json
import os
from contextlib import closing
from dataclasses import replace
from time import time
from types import SimpleNamespace
from uuid import uuid4

import pytest

from client.device import archive
from client.device.archive_keys import ArchiveError, ArchiveOmitted, open_archive
from client.device.backup_provider import DeviceBackupSecurityProvider
from client.protocol.canonical import canonical_json_bytes
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.backup import BackupManager
from client.recovery.errors import BackupCryptoError, BackupKeyError
from client.recovery.models import AccountContext
from client.recovery.recovery import RecoveryManager
from client.storage.archives import ArchiveRepository, maintain_archives
from client.storage.messages import MessageRepository
from tests.device.recovery_contract import packets
from tests.device.test_backup_provider import session
from tests.device.test_key_transfer import start, state
from tests.device.test_recovery_authorization import pair, repository


DAY = 24 * 60 * 60
CAROL = str(uuid4())
run = asyncio.run


@pytest.fixture
def clock(monkeypatch):
    now = SimpleNamespace(offset=0)
    for name in ("client.device.archive", "client.device.archive_keys", "client.storage.archives"):
        monkeypatch.setattr(name + ".time", lambda: time() + now.offset)
    return now


def with_archive(repo, access, ctx, secret, denied, action="create"):
    grant = open_archive(access, ctx, secret, action, lambda: access.is_unlocked(ctx))
    maintain_archives(repo.database, ctx, initialize=True)
    return replace(repo, archive=ArchiveRepository(repo.database, grant, lambda _, user, device: user not in denied),
                   omitted=set())


def capture(repo, packet, text):
    message = MessageRepository(repo.database, repo.scope).save_message(packet)
    repo.archive.save(message, archive._received(repo.archive.grant, message, text))
    return message


def text(repo, message):
    result = repo.archive.read(message.id)
    return None if result is None else result[2]


@pytest.fixture
def local(session, vault_root, packets, clock):
    security, access, ctx, *_ = session
    run(security.provision(ctx))
    f = SimpleNamespace(ctx=ctx, access=access, denied=set(), secret=os.urandom(32), clock=clock,
                        account=AccountContext(ctx.scope.account_id, ctx.device_id),
                        storage=LocalFileBackupStorage(vault_root / "snapshots"))
    f.repo = with_archive(repository(vault_root / "source.db", ctx.scope), access, ctx, f.secret, f.denied)

    def reopen(action, name=None):
        base = f.repo if name is None else repository(vault_root / name, ctx.scope)
        return with_archive(base, access, ctx, f.secret, f.denied, action)

    f.reopen = reopen
    f.backup = lambda ref: BackupManager(f.repo, f.storage, key_provider=run(security.backup_keys(ctx))
                                         ).create_backup(f.account, ref)
    f.restore = lambda repo, ref, **kw: RecoveryManager(repo, f.storage, key_provider=run(security.restore_keys(ctx))
                                                        ).restore_backup(f.account, ref, **kw)
    f.first = capture(f.repo, packets[0], b"private-one")
    f.other = dict(packets[1], sender_id=CAROL)
    return f


def test_revoked_peer_does_not_block_new_or_old_backups(local):
    f = local
    second = capture(f.repo, f.other, b"private-two")
    f.backup("before.enc")
    f.denied.add(f.first.sender_id)
    assert f.backup("after.enc").message_count == 2
    assert f.repo.omitted == {f.first.id}
    for ref, omitted in (("before.enc", {f.first.id}), ("after.enc", set())):
        target = f.reopen("enable", ref + ".db")
        for dry in (True, False):
            assert f.restore(target, ref, dry_run=dry).inserted == 2
            assert target.omitted == omitted
        assert len(target.snapshot_messages(f.account.account_id)) == 2
        assert text(target, second) == b"private-two" and text(target, f.first) is None
    # The decision is about access, so an older backup still holds the copy if the peer is approved again.
    f.denied.clear()
    f.restore(target, "before.enc")
    assert text(target, f.first) == b"private-one"


def test_rotated_out_key_does_not_block_newer_copies(local):
    f = local
    f.reopen("rotate")
    f.repo = f.reopen("enable")
    f.clock.offset = 20 * DAY
    second = capture(f.repo, f.other, b"private-two")
    f.backup("day20.enc")
    f.clock.offset = 31 * DAY
    target = f.reopen("enable", "target.db")
    assert f.restore(target, "day20.enc").inserted == 2
    assert target.omitted == {f.first.id}
    assert text(target, second) == b"private-two"


def test_recreated_archive_restores_envelopes_only(local):
    f = local
    f.backup("old.enc")
    assert open_archive(f.access, f.ctx, f.secret, "revoke", lambda: True) is None
    target = f.reopen("create", "target.db")
    assert f.restore(target, "old.enc").inserted == 1
    assert target.omitted == {f.first.id} and text(target, f.first) is None


def test_locking_during_a_key_lookup_is_not_a_missing_key(local):
    grant = local.repo.archive.grant

    class Closing(dict):
        def get(self, *args):
            grant.close()
            return super().get(*args)

    grant._keys = Closing(grant._keys)
    with pytest.raises(BackupCryptoError):
        local.backup("locked.enc")
    grant._binding.stopped.clear()
    with pytest.raises(ArchiveError) as failure:
        grant._derive_record(grant.active, bytes(32), b"aad", writing=False)
    assert not isinstance(failure.value, ArchiveOmitted)


def test_narrow_snapshot_keeps_archived_messages(local):
    f = local
    stranger = MessageRepository(f.repo.database, f.repo.scope).save_message(f.other)
    ids = lambda selection: {str(item.id) for item in
                             replace(f.repo, selection=selection).snapshot_messages(f.account.account_id)}
    assert ids("all") == {f.first.id, stranger.id}
    assert ids("restored") == ids("verified") == {f.first.id}


@pytest.mark.parametrize("fault", ["ciphertext", "swapped", "locked", "missing", "denied_device"])
def test_other_archive_failures_still_reject_everything(local, fault):
    f = local
    second = capture(f.repo, f.other, b"private-two")
    if fault in ("ciphertext", "swapped"):
        with closing(f.repo.database.connect()) as db, db:
            blob, = db.execute("SELECT record FROM encrypted_history WHERE message_id=?", (second.id,)).fetchone()
            if fault == "ciphertext":
                row = json.loads(blob)
                row["ciphertext"] = ("A" if row["ciphertext"][0] != "A" else "B") + row["ciphertext"][1:]
                blob = canonical_json_bytes(row)
            db.execute("UPDATE encrypted_history SET record=? WHERE message_id IN (?,?)", (blob, second.id, f.first.id))
        with pytest.raises(BackupCryptoError):
            f.backup("bad.enc")
        assert not f.storage.exists("bad.enc")
        return
    f.backup("good.enc")
    target = f.reopen("enable", "target.db")
    if fault == "missing":
        with pytest.raises(BackupKeyError):
            f.restore(replace(target, archive=None), "good.enc")
    else:
        if fault == "locked":
            target.archive.grant.close()
        else:
            # The policy denies every peer when this device itself is stopped.
            target.archive.allowed = lambda *_: False
            target.archive.grant._current = lambda: False
        with pytest.raises(BackupCryptoError):
            f.restore(target, "good.enc")
    assert not replace(target, archive=None).snapshot_messages(f.account.account_id)


@pytest.fixture
def move(pair, packets, vault_root, clock):
    a, b, _, _ = pair
    f = SimpleNamespace(a=a, b=b, clock=clock, denied_a=set(), denied_b=set())

    def history(device, denied):
        # The device pair is shared by the module, so each test starts from a new archive.
        secret = getattr(device, "archive_secret", None)
        if secret is None:
            secret = device.archive_secret = os.urandom(32)
        else:
            open_archive(device.access, device.ctx, secret, "revoke", lambda: True)
        repo = repository(vault_root / (device.ctx.device_id + ".db"), device.ctx.scope)
        return with_archive(repo, device.access, device.ctx, secret, denied)

    f.source, f.target = history(a, f.denied_a), history(b, f.denied_b)
    security = DeviceBackupSecurityProvider(a.access, authorized=lambda ctx: ctx == a.ctx)
    storage = LocalFileBackupStorage(vault_root / "bound")
    f.first = capture(f.source, packets[0], b"private-one")
    clock.offset = 20 * DAY
    f.second = capture(f.source, dict(packets[1], sender_id=CAROL), b"private-two")
    BackupManager(f.source, storage, key_provider=run(security.backup_keys(a.ctx))).create_backup(a.account, "copy.enc")
    manager = RecoveryManager(f.source, storage, key_provider=run(security.restore_keys(a.ctx)))
    f.start = lambda: start(a, b, f.target, manager, "copy.enc")
    return f


def finish(f, flow, *, readable, omitted):
    flow.target.accept(flow.delivery)
    assert flow.target.restore(dry_run=True).result.inserted == 2
    assert flow.target.omitted == omitted
    assert flow.target.restore().result.inserted == 2
    assert flow.target.omitted == omitted and state(flow) == "consumed"
    assert text(f.target, f.first) == (b"private-one" if "first" in readable else None)
    assert text(f.target, f.second) == (b"private-two" if "second" in readable else None)
    assert len(replace(f.target, archive=None).snapshot_messages(f.b.account.account_id)) == 2


@pytest.mark.parametrize("reason", ["expired", "peer"])
def test_source_leaves_out_one_copy_before_binding(move, reason):
    f = move
    if reason == "expired":
        f.clock.offset = 31 * DAY
    else:
        f.denied_a.add(f.first.sender_id)
    flow = f.start()
    assert flow.source.omitted == 1 and len(flow.source.terms.archive_keys) == 1
    finish(f, flow, readable=("second",), omitted=0)


def test_source_without_usable_copies_binds_no_archive_key(move):
    f = move
    f.clock.offset = 51 * DAY
    flow = f.start()
    assert flow.source.omitted == 2 and flow.source.terms.archive_keys == ()
    finish(f, flow, readable=(), omitted=0)


@pytest.mark.parametrize("reason", ["expired", "peer"])
def test_target_leaves_out_a_copy_that_became_unusable_in_transit(move, reason):
    f = move
    flow = f.start()
    assert flow.source.omitted == 0
    if reason == "expired":
        f.clock.offset = 31 * DAY
    else:
        f.denied_b.add(f.first.sender_id)
    finish(f, flow, readable=("second",), omitted=1)


def test_locked_source_archive_still_refuses_the_transfer(move):
    f = move
    f.source.archive.grant.close()
    with pytest.raises(ArchiveError) as failure:
        f.start()
    assert not isinstance(failure.value, ArchiveOmitted)
