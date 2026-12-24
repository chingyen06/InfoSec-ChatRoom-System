import asyncio
import json
import os
from contextlib import closing
from dataclasses import replace
from uuid import UUID, uuid4

import pytest
from cryptography.exceptions import InvalidTag

from client.application.context import ContextStamp
from client.device import archive
from client.device.archive_keys import ArchiveError, RETENTION, open_archive
from client.domain.context import AccountScope
from client.domain.messages import MessageEnvelope
from client.integrations.recovery_repository import RecoveryRepositoryAdapter
from client.protocol import SecureMessageEnvelope
from client.protocol.canonical import canonical_json_bytes
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.archive import ARCHIVE_EXTENSION
from client.recovery.backup import BackupManager
from client.recovery.errors import BackupCryptoError, BackupKeyError
from client.recovery.models import AccountContext
from client.recovery.recovery import RecoveryManager
from client.storage.archives import ArchiveRepository, maintain_archives
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository
from tests.device.recovery_contract import packets
from tests.device.test_backup_provider import session


def test_separate_unlock_rotation_and_revocation(session, vault_root, packets):
    _, access, context, device_secret, _, _ = session
    password = os.urandom(32)
    message = MessageEnvelope.from_message_out(packets[0])

    def unlock(action, secret=password, ctx=context):
        return open_archive(access, ctx, secret, action, lambda: True)

    for action, secret in (("read", password), ("enable", password), ("create", device_secret), ("create", b"")):
        with pytest.raises(ArchiveError):
            unlock(action, secret)
    assert not list(vault_root.rglob("archive.v1"))
    grant = unlock("create")
    path, = vault_root.rglob("archive.v1")
    assert grant._keys[grant.active][0] not in path.read_bytes()
    blob = archive._received(grant, message, b"private-text")
    assert archive.open_record(grant, message, blob)[2] == b"private-text"
    for ctx in (replace(context, login_id=uuid4()), replace(context, device_id=uuid4()),
                replace(context, scope=replace(context.scope, server_url="https://other.test"))):
        with pytest.raises(ArchiveError):
            unlock("read", ctx=ctx)
    with pytest.raises(ArchiveError):
        unlock("read", os.urandom(32))
    rotated = unlock("rotate")
    assert rotated.active != grant.active
    assert archive.open_record(rotated, message, blob)[2] == b"private-text"
    with pytest.raises(ArchiveError):
        archive._received(rotated, message, b"private-text")
    with pytest.raises(ArchiveError):
        grant.check()
    enabled = unlock("enable")
    with pytest.raises(ArchiveError):
        enabled._derive_record(grant.active, os.urandom(32), b"aad", writing=True)
    access.clear()
    with pytest.raises(ArchiveError):
        enabled.check()
    access.unlock(context, device_secret)
    assert unlock("revoke") is None
    with pytest.raises(ArchiveError):
        unlock("read")
    with pytest.raises(ArchiveError):
        archive.open_record(unlock("create"), message, blob)


def test_archive_binding_retention_and_strict_encoding(session, packets, monkeypatch):
    _, access, context, *_ = session
    grant = open_archive(access, context, os.urandom(32), "create", lambda: True)
    message, other = map(MessageEnvelope.from_message_out, packets)
    blob = archive._received(grant, message, b"private-text")
    row = json.loads(blob)
    second = json.loads(archive._received(grant, message, b"private-text"))
    assert row["salt"] != second["salt"] and row["nonce"] != second["nonce"]
    for field in ("salt", "nonce", "ciphertext", "key"):
        changed = ("A" if row[field][0] != "A" else "B") + row[field][1:]
        with pytest.raises(ArchiveError):
            archive.open_record(grant, message, canonical_json_bytes(dict(row, **{field: changed})))
    for invalid in (blob + b" ", b'{"key":"x",' + blob[1:], canonical_json_bytes(dict(row, version=True)),
                    canonical_json_bytes(dict(row, captured=row["captured"] - 1))):
        with pytest.raises(ArchiveError):
            archive.open_record(grant, message, invalid)
    for wrong in (other, MessageEnvelope.from_message_out(dict(packets[0], created_at="2026-12-18T00:00:00Z"))):
        with pytest.raises(ArchiveError):
            archive.open_record(grant, wrong, blob)
    monkeypatch.setattr(archive, "time", lambda: row["captured"] + RETENTION)
    with pytest.raises(ArchiveError):
        archive.open_record(grant, message, blob)


def test_local_ticket_bound_to_intent_echo_and_authorization(session, packets, monkeypatch):
    _, access, context, *_ = session
    sender = ContextStamp(AccountScope(context.scope.server_url, packets[0]["sender_id"]),
                          uuid4(), packets[0]["sender_device_id"])
    access.unlock(sender, os.urandom(32))
    material = asyncio.run(access.provision(sender.scope, "sender"))
    asyncio.run(access.bind_device(material, sender.device_id))
    allowed = True
    grant = open_archive(access, sender, os.urandom(32), "create", lambda: allowed)
    local_id = str(uuid4())
    message, other = map(MessageEnvelope.from_message_out, packets)
    protected = SecureMessageEnvelope.from_message_out(packets[0])
    pending = archive._prepared(grant, local_id, protected, b"private-text")
    assert b"private-text" not in pending
    with pytest.raises(ArchiveError):
        archive.open_record(grant, message, pending)
    for wrong_id, echo in ((str(uuid4()), message), (local_id, other)):
        with pytest.raises(InvalidTag) as failure:
            archive._confirmed(grant, wrong_id, echo, pending)
        assert b"private-text" not in str(failure.value).encode()
    captured = json.loads(pending)["captured"]
    monkeypatch.setattr(archive, "time", lambda: captured + 10)
    blob = archive._confirmed(grant, local_id, message, pending)
    assert archive.open_record(grant, message, blob) == ("sent", captured, b"private-text")
    allowed = False
    with pytest.raises(ArchiveError):
        archive.open_record(grant, message, blob)


def test_atomic_restore_and_no_plaintext(session, packets, vault_root, monkeypatch):
    security, access, context, *_ = session
    owner = UUID(context.scope.account_id)
    account = AccountContext(owner, context.device_id)
    asyncio.run(security.provision(context))
    grant = open_archive(access, context, os.urandom(32), "create", lambda: True)

    def create(name):
        db = LocalDatabase(vault_root / name)
        MessageRepository(db, context.scope).save_account("recipient")
        maintain_archives(db, context, initialize=True)
        return RecoveryRepositoryAdapter(db, context.scope, archive=ArchiveRepository(db, grant, lambda *_: True))

    source, target = create("source.db"), create("target.db")
    source.import_messages_atomic(owner, [source.encode_message(p) for p in packets])
    first, second = map(MessageEnvelope.from_message_out, packets)
    blob = archive._received(grant, first, b"private-text")
    source.archive.save(first, blob)
    records = source.snapshot_messages(owner)
    saved = next(r for r in records if ARCHIVE_EXTENSION in r.extensions)
    assert saved.extensions[ARCHIVE_EXTENSION] == blob.decode()
    with pytest.raises(BackupKeyError):
        replace(target, archive=None).import_messages_atomic(owner, records)
    forged = replace(next(r for r in records if str(r.id) == second.id), extensions={
        **source.encode_message(second).extensions, ARCHIVE_EXTENSION: blob.decode()})
    for dry in (True, False):
        with pytest.raises(BackupCryptoError):
            target.import_messages_atomic(owner, [saved, forged], dry_run=dry)
        assert not target.snapshot_messages(owner)
    storage = LocalFileBackupStorage(vault_root)
    keys = asyncio.run(security.backup_keys(context))
    BackupManager(source, storage, key_provider=keys).create_backup(account, "history.enc")
    restore = RecoveryManager(target, storage, key_provider=asyncio.run(security.restore_keys(context)))
    restore.restore_backup(account, "history.enc", dry_run=True)
    assert not target.snapshot_messages(owner)
    for _ in range(2):
        restore.restore_backup(account, "history.enc")
        assert target.archive.read(first.id)[2] == b"private-text"
        assert target.archive.read(second.id) is None
    with closing(target.database.connect()) as db:
        assert db.execute("SELECT COUNT(*) FROM encrypted_history").fetchone()[0] == 1
        assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0
    for path in vault_root.rglob("*"):
        if path.is_file():
            assert b"private-text" not in path.read_bytes()
    captured = json.loads(blob)["captured"]
    with monkeypatch.context() as clock:
        clock.setattr(archive, "time", lambda: captured + RETENTION)
        clock.setattr("client.storage.archives.time", lambda: captured + RETENTION)
        maintain_archives(source.database, context)
        assert source.archive.read(first.id) is None
        source.import_messages_atomic(owner, records)
        with closing(source.database.connect()) as db:
            assert db.execute("SELECT COUNT(*) FROM encrypted_history").fetchone()[0] == 0
        assert len(source.snapshot_messages(owner)) == 2
    target.archive.allowed = lambda *_: False
    with pytest.raises(ArchiveError):
        target.archive.read(first.id)
