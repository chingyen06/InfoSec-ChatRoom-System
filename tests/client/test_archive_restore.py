"""M2 acceptance of existing same-device archive behavior; no recovery policy shim."""

import asyncio
import hashlib
import json
import os
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

from client.application.context import ContextStamp
from client.device import archive
from client.device.archive_keys import RETENTION, open_archive
from client.device.backup_keys import KeyState
from client.device.backup_provider import DeviceBackupSecurityProvider
from client.domain.context import AccountScope
from client.domain.messages import MessageEnvelope
from client.integrations.device_keys import DeviceKeyAccess
from client.integrations.recovery_repository import RecoveryRepositoryAdapter
from client.protocol.canonical import canonical_json_bytes
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.archive import ARCHIVE_EXTENSION, attach_archive, split_archive
from client.recovery.backup import BackupManager
from client.recovery.errors import BackupCryptoError, BackupKeyError
from client.recovery.models import AccountContext
from client.recovery.recovery import RecoveryManager
from client.storage.archives import ArchiveRepository, maintain_archives
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository
from tests.protocol.test_messaging_adapter import Endpoint, connect


class ArchiveRestoreFixture(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-archive-restore-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.started = self.now = int(time.time())
        # Advance only archive retention clocks. Backup/device grants keep their real checks.
        for name in ("client.device.archive.time", "client.storage.archives.time"):
            clock = patch(name, lambda: self.now)
            clock.start()
            self.addCleanup(clock.stop)
        keys = {}
        sender, recipient = Endpoint(keys), Endpoint(keys)
        for endpoint in (sender, recipient):
            self.addCleanup(endpoint.api.close)
        sid = connect(sender, recipient)
        packets = []
        for _ in range(2):
            raw = sender.send(recipient, sid=sid)
            self.assertEqual(recipient.api.receive_frame(raw).plaintext, b"private-text")
            packets.append(dict(json.loads(raw)["data"], created_at="2026-12-19T00:00:00Z"))
        self.messages = tuple(map(MessageEnvelope.from_message_out, packets))
        scope = AccountScope(recipient.scope.server_url, recipient.user)
        self.context = ContextStamp(scope, str(uuid4()), recipient.device)
        self.owner = UUID(scope.account_id)
        self.account = AccountContext(self.owner, self.context.device_id)
        key_root = self.root / "device-keys"
        key_root.mkdir(mode=0o700)
        self.access = DeviceKeyAccess(key_root)
        self.access.unlock(self.context, os.urandom(32))
        self.addCleanup(self.access.clear)
        material = asyncio.run(self.access.provision(scope, "archive-recipient"))
        asyncio.run(self.access.bind_device(material, self.context.device_id))
        self.security = DeviceBackupSecurityProvider(self.access, authorized=lambda ctx: ctx == self.context)
        self.key_id = asyncio.run(self.security.provision(self.context))
        self.encrypt_keys = asyncio.run(self.security.backup_keys(self.context))
        self.restore_keys = asyncio.run(self.security.restore_keys(self.context))
        self.grant = open_archive(self.access, self.context, os.urandom(32), "create", lambda: True)
        self.addCleanup(self.grant.close)
        self.source = self.repository("source.db")
        self.target = self.repository("target.db")
        self.source.import_messages_atomic(self.owner, [self.source.encode_message(m) for m in self.messages])
        self.blobs = []
        for index, message in enumerate(self.messages):
            self.now = self.started + index
            blob = archive._received(self.grant, message, b"private-text")
            self.source.archive.save(message, blob)
            self.blobs.append(blob)
        self.now = self.started + 2
        self.storage = LocalFileBackupStorage(self.root / "backups")

    def repository(self, name):
        database = LocalDatabase(self.root / name)
        MessageRepository(database, self.context.scope).save_account("archive-recipient")
        maintain_archives(database, self.context, initialize=True)
        copies = ArchiveRepository(database, self.grant, lambda *_: True)
        return RecoveryRepositoryAdapter(database, self.context.scope, archive=copies)

    def backup(self, name="mixed.enc", records=None):
        if records is None:
            repository = self.source
        else:
            class Snapshot:
                def snapshot_messages(inner, owner):
                    self.assertEqual(owner, self.owner)
                    return records
            repository = Snapshot()
        return BackupManager(repository, self.storage, key_provider=self.encrypt_keys).create_backup(self.account, name)

    def restore(self, name="mixed.enc", *, dry_run=False):
        manager = RecoveryManager(self.target, self.storage, key_provider=self.restore_keys)
        return manager.restore_backup(self.account, name, dry_run=dry_run)

    def files(self):
        return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in self.storage.base_dir.glob("*.enc")}

    def state(self):
        with closing(self.target.database.connect()) as db:
            return tuple(tuple(tuple(row) for row in db.execute(query)) for query in (
                "SELECT message_id,raw_json FROM envelopes ORDER BY message_id",
                "SELECT message_id,captured,record FROM encrypted_history ORDER BY message_id",
                "SELECT * FROM outbox", "SELECT * FROM message_states ORDER BY message_id"))

    def assert_mixed_restored(self):
        with closing(self.target.database.connect()) as db:
            rows = dict(db.execute("SELECT message_id,raw_json FROM envelopes"))
            self.assertEqual(rows, {m.id: m.raw_json for m in self.messages})
            copies = db.execute("SELECT message_id,captured FROM encrypted_history").fetchall()
            self.assertEqual([tuple(row) for row in copies], [(self.messages[1].id, self.started + 1)])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 0)
            self.assertEqual([tuple(row) for row in db.execute(
                "SELECT verification_state,decryption_state,is_read FROM message_states")],
                [("pending", "pending", 0), ("pending", "pending", 0)])
        self.assertIsNone(self.target.archive.read(self.messages[0].id))
        self.assertEqual(self.target.archive.read(self.messages[1].id)[2], b"private-text")


class ArchiveRestoreTests(ArchiveRestoreFixture):
    def test_expired_copy_preserves_other_history_originals_and_backups(self):
        self.backup()
        self.backup("other.enc")
        files, empty = self.files(), self.state()
        self.now = self.started + RETENTION
        preview = self.restore(dry_run=True)
        self.assertEqual((preview.total_in_backup, preview.inserted, preview.skipped), (2, 2, 0))
        self.assertEqual(self.state(), empty)
        restored = self.restore()
        self.assertEqual((restored.inserted, restored.skipped), (2, 0))
        self.assert_mixed_restored()
        self.assertEqual(self.files(), files)
        duplicate = self.restore()
        self.assertEqual((duplicate.inserted, duplicate.skipped), (0, 2))
        self.assert_mixed_restored()

    def test_archive_expiring_between_preview_and_execution_is_rechecked(self):
        self.backup()
        empty, files = self.state(), self.files()
        preview = self.restore(dry_run=True)
        self.assertEqual(preview.inserted, 2)
        self.assertEqual(self.state(), empty)
        self.now = self.started + RETENTION
        self.assertEqual(self.restore().inserted, 2)
        self.assert_mixed_restored()
        self.assertEqual(self.files(), files)

    def test_backup_created_after_expiry_keeps_original_and_valid_copy(self):
        self.now = self.started + RETENTION
        records = self.source.snapshot_messages(self.owner)
        copies = {str(record.id): ARCHIVE_EXTENSION in record.extensions for record in records}
        self.assertEqual(copies, {self.messages[0].id: False, self.messages[1].id: True})
        self.assertEqual(self.backup().message_count, 2)
        self.assertEqual(self.restore().inserted, 2)
        self.assert_mixed_restored()
        # Snapshot filtering must not rewrite the original stored archive.
        with closing(self.source.database.connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM encrypted_history").fetchone()[0], 2)

    def test_corrupt_or_unknown_expired_copy_rejects_entire_import_atomically(self):
        records = self.source.snapshot_messages(self.owner)
        original = next(r for r in records if str(r.id) == self.messages[0].id)
        other = next(r for r in records if str(r.id) == self.messages[1].id)
        plain, _ = split_archive(original)
        for damage in ("ciphertext", "unknown_version"):
            with self.subTest(damage=damage):
                row = json.loads(self.blobs[0])
                if damage == "ciphertext":
                    row["ciphertext"] = ("A" if row["ciphertext"][0] != "A" else "B") + row["ciphertext"][1:]
                else:
                    row["version"] = 999
                forged = attach_archive(plain, canonical_json_bytes(row).decode("ascii"))
                self.now = self.started + 2
                name = damage.replace("_", "-") + ".enc"
                self.backup(name, [other, forged])
                files, empty = self.files(), self.state()
                self.now = self.started + RETENTION
                for dry_run in (True, False):
                    with self.assertRaises(BackupCryptoError):
                        self.restore(name, dry_run=dry_run)
                    self.assertEqual(self.state(), empty)
                    self.assertEqual(self.files(), files)

    def test_archive_unlock_loss_is_not_treated_as_an_expired_copy(self):
        self.backup()
        files, empty = self.files(), self.state()
        self.grant.close()
        for dry_run in (True, False):
            with self.assertRaises(BackupCryptoError):
                self.restore(dry_run=dry_run)
            self.assertEqual(self.state(), empty)
            self.assertEqual(self.files(), files)

    def test_revoked_backup_key_rejects_whole_restore_before_import(self):
        self.backup()
        files, empty = self.files(), self.state()
        asyncio.run(self.security.retire(self.context, self.key_id, KeyState.REVOKED))
        for dry_run in (True, False):
            with self.assertRaises(BackupKeyError):
                self.restore(dry_run=dry_run)
            self.assertEqual(self.state(), empty)
            self.assertEqual(self.files(), files)
