"""Actual P4 encrypted backup/recovery using the P2 SQLite repository adapter."""

import base64
import json
import tempfile
import unittest
import uuid
from contextlib import closing
from pathlib import Path

from client.domain.context import AccountScope
from client.integrations.recovery_repository import P2_ENVELOPE_EXTENSION, RecoveryRepositoryAdapter
from client.recovery.adapters.aesgcm_cipher import InMemoryDemoKeyProvider
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.backup import BackupManager
from client.recovery.errors import AccountScopeError, AuthorizationRequiredError, BackupCryptoError, BackupKeyError, MessageConflictError
from client.recovery.models import AccountContext, RecoveryRequestStatus, RecoveryStatus
from client.recovery.recovery import RecoveryManager, RecoveryRequestManager
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository
from tests.client.test_messages import ALICE, BOB, message_out
from tests.client.test_schema_v2 import SERVER, SESSION


class RecoveryRepositoryManagerTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-p4-managers-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.scope = AccountScope(SERVER, ALICE)
        self.account = AccountContext(uuid.UUID(ALICE), "existing-same-device")
        self.source_db = LocalDatabase(self.directory / "source.sqlite3")
        self.target_db = LocalDatabase(self.directory / "target.sqlite3")
        self.source = RecoveryRepositoryAdapter(self.source_db, self.scope)
        self.target = RecoveryRepositoryAdapter(self.target_db, self.scope)
        for database in (self.source_db, self.target_db):
            MessageRepository(database, self.scope).save_account("alice")
        self.storage = LocalFileBackupStorage(self.directory / "backups")
        # Public P4 demo provider is deliberately confined to these tests.
        self.keys = InMemoryDemoKeyProvider()
        self.key_id = self.keys.create_ephemeral_key(self.account.account_id)
        self.backup = BackupManager(self.source, self.storage, key_provider=self.keys)
        self.recovery = RecoveryManager(self.target, self.storage, key_provider=self.keys)
        self.payload = message_out(session_id=SESSION)
        self.payload[P2_ENVELOPE_EXTENSION] = "original top-level collision"
        self.payload["extensions"][P2_ENVELOPE_EXTENSION] = {"nested": "collision"}
        MessageRepository(self.source_db, self.scope).save_message(self.payload)

    def test_real_aead_backup_and_same_device_restore_preserve_complete_p2_envelope(self):
        result = self.backup.create_backup(self.account, "messages.enc")
        raw = self.storage.read_bytes("messages.enc")
        key = self.keys.get_backup_key(self.account.account_id, self.key_id)
        self.assertNotIn(key, raw)
        self.assertNotIn(self.payload["ciphertext"].encode(), raw)
        self.assertNotIn(self.payload["id"].encode(), raw)
        self.assertEqual(result.message_count, 1)
        request, restored = RecoveryRequestManager().execute_same_device_restore(self.account, self.recovery, "messages.enc")
        self.assertEqual(request.status, RecoveryRequestStatus.COMPLETED)
        self.assertEqual((restored.status, restored.inserted, restored.skipped), (RecoveryStatus.SUCCEEDED, 1, 0))
        stored = MessageRepository(self.target_db, self.scope).get_message(self.payload["id"])
        self.assertEqual(stored.to_message_out(), self.payload)
        again = self.recovery.restore_backup(self.account, "messages.enc")
        self.assertEqual((again.inserted, again.skipped), (0, 1))
        with closing(self.target_db.connect()) as db:
            self.assertEqual(tuple(db.execute("SELECT verification_state,decryption_state,is_read FROM message_states").fetchone()),
                             ("pending", "pending", 0))
            self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM sync_checkpoints").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM local_devices").fetchone()[0], 0)

    def test_real_recovery_dry_run_keeps_existing_local_history_and_security_state(self):
        self.backup.create_backup(self.account, "messages.enc")
        retained = message_out(id=str(uuid.uuid4()), ciphertext="unrelated-local-envelope")
        MessageRepository(self.target_db, self.scope).save_message(retained)
        with closing(self.target_db.connect()) as db:
            with db:
                db.execute("UPDATE message_states SET verification_state='verified',decryption_state='decrypted',is_read=1")
        dry = self.recovery.restore_backup(self.account, "messages.enc", dry_run=True)
        self.assertEqual((dry.inserted, dry.dry_run), (1, True))
        self.assertIsNone(MessageRepository(self.target_db, self.scope).get_message(self.payload["id"]))
        self.recovery.restore_backup(self.account, "messages.enc")
        self.assertEqual(MessageRepository(self.target_db, self.scope).get_message(retained["id"]).to_message_out(), retained)
        with closing(self.target_db.connect()) as db:
            self.assertEqual(tuple(db.execute("SELECT verification_state,decryption_state,is_read FROM message_states WHERE message_id=?",
                                              (retained["id"],)).fetchone()), ("verified", "decrypted", 1))

    def test_authenticated_backup_from_other_server_is_rejected_before_import(self):
        self.backup.create_backup(self.account, "messages.enc")
        foreign_scope = AccountScope("https://another.example.test", ALICE)
        MessageRepository(self.target_db, foreign_scope).save_account("alice")
        manager = RecoveryManager(RecoveryRepositoryAdapter(self.target_db, foreign_scope), self.storage, key_provider=self.keys)
        with self.assertRaises(AccountScopeError):
            manager.restore_backup(self.account, "messages.enc")
        self.assertEqual(self.target.snapshot_messages(self.account.account_id), [])
        self.assertEqual(RecoveryRepositoryAdapter(self.target_db, foreign_scope).snapshot_messages(self.account.account_id), [])
        self.keys.create_ephemeral_key(uuid.UUID(BOB))
        with self.assertRaises(AccountScopeError):
            self.backup.create_backup(AccountContext(uuid.UUID(BOB), "foreign-device"), "wrong-owner.enc")
        self.assertFalse(self.storage.exists("wrong-owner.enc"))

    def test_recovery_rejects_security_field_conflict_without_resetting_local_state(self):
        self.backup.create_backup(self.account, "messages.enc")
        local = dict(self.payload, signature="another-archived-signature")
        MessageRepository(self.target_db, self.scope).save_message(local)
        with self.assertRaises(MessageConflictError) as caught:
            self.recovery.restore_backup(self.account, "messages.enc")
        self.assertIn("signature", caught.exception.conflicts[0].differing_fields)
        self.assertEqual(MessageRepository(self.target_db, self.scope).get_message(local["id"]).to_message_out(), local)

    def test_tampered_backup_fails_aead_before_repository_import(self):
        self.backup.create_backup(self.account, "messages.enc")
        document = json.loads(self.storage.read_bytes("messages.enc"))
        cipher = bytearray(base64.b64decode(document["ciphertext"]))
        cipher[0] ^= 1
        document["ciphertext"] = base64.b64encode(cipher).decode()
        self.storage.write_atomic("tampered.enc", json.dumps(document).encode())
        with self.assertRaises(BackupCryptoError):
            self.recovery.restore_backup(self.account, "tampered.enc")
        self.assertEqual(self.target.snapshot_messages(self.account.account_id), [])

    def test_formal_key_provider_and_cross_device_authorization_are_not_bypassed(self):
        with self.assertRaises(BackupKeyError):
            BackupManager(self.source, self.storage).create_backup(self.account, "unconfigured.enc")
        self.assertFalse(self.storage.exists("unconfigured.enc"))
        requests = RecoveryRequestManager()
        request = requests.create_cross_device_request(self.account, target_device_id="new-device", backup_ref="messages.enc")
        with self.assertRaises(AuthorizationRequiredError):
            requests.execute_cross_device_restore(request.request_id,
                account=AccountContext(self.account.account_id, "new-device"), recovery_manager=self.recovery)
        self.assertEqual(requests.get_request(request.request_id).status, RecoveryRequestStatus.PENDING_AUTH)
        self.assertEqual(self.target.snapshot_messages(self.account.account_id), [])
