"""Explicit Member 3 / Member 4 compatibility gate for authenticated v2 envelopes.

Run with python -m pytest tests/device/recovery_contract.py -q.
SyncManager._reconcile_extension_drift must distinguish changes to protected
v2 fields from optional metadata. Preserve the conflicting remote record for
atomic conflict detection. No part of its page or checkpoint may be committed.
"""

import json
from uuid import uuid4

import pytest

from client.crypto.serialization import decode_base64, encode_base64
from client.domain.context import AccountScope
from client.integrations.recovery_repository import RecoveryRepositoryAdapter
from client.protocol import SecureMessageEnvelope
from client.recovery.adapters.aesgcm_cipher import InMemoryDemoKeyProvider
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.adapters.sqlite_repository import SQLiteMessageRepository
from client.recovery.backup import BackupManager
from client.recovery.errors import BackupKeyError, MessageConflictError
from client.recovery.models import AccountContext, MessageRecord, RemoteMessagePage
from client.recovery.recovery import RecoveryManager
from client.recovery.sync import SyncManager
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository
from tests.protocol.test_messaging_adapter import Endpoint, connect


@pytest.fixture(scope="module")
def packets():
    keys = {}
    a, b = Endpoint(keys), Endpoint(keys)
    try:
        sid = connect(a, b)
        messages = []
        for _ in range(2):
            raw = a.send(b, sid=sid)
            assert b.api.receive_frame(raw).plaintext == b"private-text"
            messages.append(dict(json.loads(raw)["data"], created_at="2026-12-19T00:00:00Z"))
        return messages
    finally:
        a.api.close()
        b.api.close()


def test_ciphertext_backup_preserves_authenticated_envelope(packets, vault_root):
    original = packets[0]
    record = MessageRecord.from_message_out(original)
    account = AccountContext(record.recipient_id, original["recipient_device_id"])
    storage = LocalFileBackupStorage(vault_root)
    keys = InMemoryDemoKeyProvider()
    keys.create_ephemeral_key(account.account_id, key_id="test")
    with SQLiteMessageRepository() as source:
        source.save_messages(account.account_id, [record])
        BackupManager(source, storage, key_provider=keys).create_backup(account, "test.enc")
    with SQLiteMessageRepository() as target:
        with pytest.raises(BackupKeyError):
            RecoveryManager(target, storage).restore_backup(account, "test.enc")
        assert not target.snapshot_messages(account.account_id)
        RecoveryManager(target, storage, key_provider=keys).restore_backup(account, "test.enc")
        restored, = target.snapshot_messages(account.account_id)
        wire = restored.to_dict()
        wire.update(wire.pop("extensions"))
        assert SecureMessageEnvelope.from_message_out(wire) == SecureMessageEnvelope.from_message_out(original)
        assert restored.content_equals(record)


class Page:
    source_name = "v2-test"
    is_complete_history = True

    def __init__(self, *messages):
        self.messages = messages

    def fetch_page(self, owner, *, cursor, limit):
        return RemoteMessagePage(self.messages, "new", False)


@pytest.mark.parametrize("field", ["version", "type", "sender_device_id", "recipient_device_id", "session_id",
                                   "sequence", "signature", "nonce", "ciphertext"])
def test_sync_rejects_authenticated_field_conflicts(packets, field):
    original = packets[0]
    record = MessageRecord.from_message_out(original)
    account = AccountContext(record.recipient_id, original["recipient_device_id"])
    changed = original.copy()
    if field in ("signature", "nonce", "ciphertext"):
        value = bytearray(decode_base64(changed[field]))
        value[-1] ^= 1
        changed[field] = encode_base64(bytes(value))
    elif field == "sequence":
        changed[field] += 10
    elif field == "version":
        changed[field] = 1
    elif field == "type":
        changed[field] = "key_exchange"
    else:
        changed[field] = str(uuid4())
    page = Page(MessageRecord.from_message_out(packets[1]), MessageRecord.from_message_out(changed))
    with SQLiteMessageRepository() as repository:
        repository.save_messages(account.account_id, [record])
        try:
            SyncManager(repository, page).sync(account)
        except MessageConflictError:
            assert repository.snapshot_messages(account.account_id) == [record]
            assert repository.get_sync_checkpoint(account.account_id, page.source_name) is None
        else:
            checkpoint = repository.get_sync_checkpoint(account.account_id, page.source_name)
            pytest.fail(f"Accepted conflicting {field}, checkpoint advanced: {checkpoint is not None}")


def test_sync_preserves_nested_signature_conflict_for_p2_adapter(packets, vault_root):
    original, other = packets
    scope = AccountScope("https://chat.test", original["recipient_id"])
    account = AccountContext(scope.account_id, original["recipient_device_id"])
    database = LocalDatabase(vault_root / "sync.sqlite3")
    MessageRepository(database, scope).save_account("recipient")
    repository = RecoveryRepositoryAdapter(database, scope)
    record = repository.encode_message(original)
    repository.import_messages_atomic(account.account_id, [record])
    changed = repository.encode_message(dict(original, signature=other["signature"]))
    page = Page(repository.encode_message(other), changed)
    with pytest.raises(MessageConflictError) as error:
        SyncManager(repository, page).sync(account)
    assert "signature" in error.value.conflicts[0].differing_fields
    assert repository.snapshot_messages(account.account_id) == [record]
    assert repository.get_sync_checkpoint(account.account_id, page.source_name) is None
