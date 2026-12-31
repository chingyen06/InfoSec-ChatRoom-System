import asyncio
import dataclasses
import tempfile
import threading
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from client.application.auth import AuthenticationRequired, StaleOperationError
from client.application.backups import BackupStatus
from client.recovery.adapters.aesgcm_cipher import InMemoryDemoKeyProvider
from client.recovery.models import AccountContext, BackupConfig
from client.storage.messages import MessageRepository
from tests.client.backup_fixtures import backup_application
from tests.client.test_messages import ALICE, BOB, message_out
from tests.client.test_schema_v2 import DEVICE, SERVER, SESSION


class BackupApplicationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-backup-app-")
        self.app = backup_application(self.temporary.name)
        await self.app.login(SERVER, "alice", "fixture-password")
        await self.app.initialize_device()
        self.origin = self.app._auth.current_session.context.stamp
        self.identifier = message_out()["id"]

    async def asyncTearDown(self):
        await self.app.logout()
        await self.app._backups.close()
        await self.app._messaging.close()
        self.temporary.cleanup()

    def execute(self, sql, args=()):
        with closing(self.app._database.connect()) as db:
            with db:
                return db.execute(sql, args).fetchall()

    def files(self):
        return list(Path(self.temporary.name).rglob("*.enc"))

    def remove_fixture_message(self):
        self.execute("DELETE FROM envelopes WHERE message_id=?", (self.identifier,))

    async def preview_missing(self):
        created = await self.app.create_backup("history.enc", origin=self.origin)
        self.assertEqual(created.value.status, BackupStatus.BACKED_UP)
        self.remove_fixture_message()
        preview = await self.app.preview_restore("history.enc", origin=self.origin)
        self.assertEqual(preview.value.status, BackupStatus.PREVIEW_READY)
        return preview.value.preview_id

    async def test_public_browser_backup_preview_confirm_restore_and_scoped_listing(self):
        self.assertEqual((await self.app.backup_view()).value.status, BackupStatus.READY)
        token = await self.preview_missing()
        self.assertEqual(len(self.files()), 1)
        self.assertNotIn(message_out()["ciphertext"].encode(), self.files()[0].read_bytes())
        self.assertEqual((await self.app.backup_view()).value.backups, ("history.enc",))
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 0)
        result = await self.app.restore_backup("history.enc", token, origin=self.origin)
        self.assertEqual(result.context, self.origin)
        self.assertEqual((result.value.status, result.value.inserted), (BackupStatus.RESTORED, 1))
        envelope = MessageRepository(self.app._database, self.origin.scope).get_message(self.identifier)
        self.assertEqual(envelope.to_message_out(), message_out(session_id=SESSION))
        self.assertEqual(tuple(self.execute("SELECT verification_state,decryption_state,is_read FROM message_states")[0]),
                         ("pending", "pending", 0))
        self.assertEqual(self.execute("SELECT COUNT(*) FROM outbox")[0][0], 0)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM sync_checkpoints")[0][0], 0)

    async def test_unconfigured_device_missing_and_revoked_states_do_not_create_keys(self):
        provider = self.app._backups._security
        self.app._backups._security = None
        self.assertEqual((await self.app.backup_view()).value.status, BackupStatus.NOT_CONFIGURED)
        self.assertEqual((await self.app.create_backup("history.enc")).value.status, BackupStatus.NOT_CONFIGURED)
        self.app._backups._security = provider
        self.execute("UPDATE local_devices SET status='revoked'")
        self.assertEqual((await self.app.backup_view()).value.status, BackupStatus.REVOKED)
        self.app._auth.bind_device(self.origin, None)
        self.assertEqual((await self.app.backup_view()).value.status, BackupStatus.DEVICE_REQUIRED)
        self.assertEqual(self.files(), [])

    async def test_signed_out_and_old_context_requests_are_rejected(self):
        await self.app.login(SERVER, "alice", "fixture-password")
        with self.assertRaises(StaleOperationError):
            await self.app.create_backup("old-context.enc", origin=self.origin)
        self.assertEqual(self.files(), [])
        await self.app.logout()
        with self.assertRaises(AuthenticationRequired):
            await self.app.backup_view()

    async def test_restore_requires_current_single_use_preview_for_same_filename(self):
        self.assertEqual((await self.app.restore_backup("history.enc", None)).value.status, BackupStatus.PREVIEW_REQUIRED)
        token = await self.preview_missing()
        self.assertEqual((await self.app.restore_backup("other.enc", token)).value.status, BackupStatus.PREVIEW_REQUIRED)
        token = (await self.app.preview_restore("history.enc")).value.preview_id
        self.assertEqual((await self.app.restore_backup("history.enc", token)).value.status, BackupStatus.RESTORED)
        self.assertEqual((await self.app.restore_backup("history.enc", token)).value.status, BackupStatus.PREVIEW_REQUIRED)

    async def test_preview_does_not_write_and_changed_file_requires_new_preview(self):
        token = await self.preview_missing()
        path, = self.files()
        path.write_bytes(path.read_bytes() + b"\n")
        result = await self.app.restore_backup("history.enc", token)
        self.assertEqual(result.value.status, BackupStatus.PREVIEW_CHANGED)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 0)
        preview = await self.app.preview_restore("history.enc")
        self.assertEqual(preview.value.status, BackupStatus.PREVIEW_READY)

    async def test_new_local_conflict_is_rechecked_at_confirm_and_sanitized(self):
        token = await self.preview_missing()
        local = message_out(session_id=SESSION, signature="private conflict payload")
        MessageRepository(self.app._database, self.origin.scope).save_message(local)
        result = (await self.app.restore_backup("history.enc", token)).value
        self.assertEqual((result.status, result.conflict_count), (BackupStatus.CONFLICT, 1))
        self.assertEqual(result.conflicts[0].fields, ("signature",))
        self.assertNotIn("private conflict", repr(result) + str(dataclasses.asdict(result)))
        self.assertEqual(MessageRepository(self.app._database, self.origin.scope).get_message(self.identifier).to_message_out(), local)

    async def test_preview_conflict_reports_no_payload_and_never_issues_token(self):
        await self.app.create_backup("history.enc")
        self.execute("UPDATE envelopes SET raw_json=?", (MessageRepository(self.app._database, self.origin.scope)
                     .get_message(self.identifier).raw_json.replace("opaque-signature", "changed-signature"),))
        result = (await self.app.preview_restore("history.enc")).value
        self.assertEqual(result.status, BackupStatus.CONFLICT)
        self.assertIsNone(result.preview_id)
        self.assertEqual(result.conflicts[0].message_id, self.identifier)

    async def test_existing_backup_is_not_overwritten_and_invalid_paths_are_rejected(self):
        await self.app.create_backup("history.enc")
        path, = self.files()
        raw = path.read_bytes()
        self.assertEqual((await self.app.create_backup("history.enc")).value.status, BackupStatus.ALREADY_EXISTS)
        self.assertEqual(path.read_bytes(), raw)
        for ref in ("../outside.enc", "c:\\outside.enc", "UPPER.enc", "nul.enc", "\ud800", ""):
            with self.subTest(ref_type=type(ref).__name__):
                self.assertEqual((await self.app.create_backup(ref)).value.status, BackupStatus.INVALID_BACKUP)
        self.assertEqual(self.files(), [path])

    async def test_key_provider_missing_wrong_key_and_provider_failures_are_fixed_notices(self):
        await self.app.create_backup("history.enc")
        security = self.app.fixture_backup_security
        security.keys.register_key(ALICE, "test-backup-key", bytes(32))
        self.assertEqual((await self.app.preview_restore("history.enc")).value.status, BackupStatus.INTEGRITY_FAILED)
        security.keys = InMemoryDemoKeyProvider()
        self.assertEqual((await self.app.preview_restore("history.enc")).value.status, BackupStatus.KEY_UNAVAILABLE)
        async def failed(context):
            raise RuntimeError("private key provider detail")
        security.backup_keys = failed
        result = await self.app.backup_view()
        self.assertEqual(result.value.status, BackupStatus.PROVIDER_FAILED)
        self.assertNotIn("private", repr(result) + str(dataclasses.asdict(result.value)))

    async def test_account_server_and_device_roundtrip_invalidate_preview(self):
        token = await self.preview_missing()
        self.app._auth.bind_device(self.origin, None)
        self.app._auth.bind_device(self.app._auth.current_session.context.stamp, DEVICE)
        self.assertEqual(self.app._auth.current_session.context.stamp, self.origin)
        self.assertEqual((await self.app.restore_backup("history.enc", token)).value.status, BackupStatus.PREVIEW_REQUIRED)
        await self.app.login("https://other.example.test", "alice", "fixture-password")
        self.assertIsNone(self.app._backups._preview)
        with self.assertRaises(StaleOperationError):
            await self.app.preview_restore("history.enc", origin=self.origin)
        self.assertEqual(len(self.files()), 1)

    async def test_unverified_messages_give_way_when_the_backup_is_too_large(self):
        repository = MessageRepository(self.app._database, self.origin.scope)
        incoming = {"sender_id": BOB, "recipient_id": ALICE, "session_id": SESSION}
        verified = str(uuid.uuid4())
        repository.save_message(message_out(id=verified, **incoming))
        self.execute("UPDATE message_states SET verification_state='verified' WHERE message_id=?", (verified,))
        strangers = [str(uuid.uuid4()) for _ in range(3)]
        for identifier in strangers:
            repository.save_message(message_out(id=identifier, ciphertext="x" * 9000, **incoming))
        small = (await self.app.create_backup("all.enc")).value
        self.assertEqual((small.status, small.total, small.unverified_omitted), (BackupStatus.BACKED_UP, 5, 0))
        # The first limit is caught before the rows are loaded, the second only after encryption.
        for limit in (20_000, 40_000):
            with self.subTest(limit=limit), patch.object(BackupConfig.__init__, "__defaults__", (limit, 100_000)):
                result = (await self.app.create_backup(f"limit-{limit}.enc")).value
                self.assertEqual((result.status, result.total, result.unverified_omitted), (BackupStatus.BACKED_UP, 2, 3))
        # A login of the same account on an unknown device is no more trusted than a stranger.
        self.execute("DELETE FROM envelopes WHERE message_id IN (?,?,?)", strangers)
        forged = [str(uuid.uuid4()) for _ in range(3)]
        for identifier in forged:
            repository.save_message(message_out(id=identifier, ciphertext="x" * 9000, sender_id=ALICE,
                                                recipient_id=ALICE, session_id=SESSION))
        with patch.object(BackupConfig.__init__, "__defaults__", (20_000, 100_000)):
            result = (await self.app.create_backup("forged.enc")).value
            self.assertEqual((result.status, result.total, result.unverified_omitted), (BackupStatus.BACKED_UP, 2, 3))
        with patch.object(BackupConfig.__init__, "__defaults__", (500, 100_000)):
            self.assertEqual((await self.app.create_backup("tiny.enc")).value.status, BackupStatus.LIMIT_EXCEEDED)
        self.assertEqual(len(self.files()), 4)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 5)

    async def test_restored_messages_survive_a_flood_but_restored_junk_cannot_block_backups(self):
        repository = MessageRepository(self.app._database, self.origin.scope)
        incoming = {"sender_id": BOB, "recipient_id": ALICE, "session_id": SESSION}
        restored = str(uuid.uuid4())
        repository.save_message(message_out(id=restored, **incoming))
        await self.app.create_backup("small.enc")
        self.execute("DELETE FROM envelopes")
        token = (await self.app.preview_restore("small.enc")).value.preview_id
        self.assertEqual(self.execute("SELECT 1 FROM sqlite_master WHERE name='restored_messages'"), [])
        self.assertEqual((await self.app.restore_backup("small.enc", token)).value.inserted, 2)
        for _ in range(3):
            repository.save_message(message_out(id=str(uuid.uuid4()), ciphertext="x" * 9000, **incoming))
        with patch.object(BackupConfig.__init__, "__defaults__", (20_000, 100_000)):
            result = (await self.app.create_backup("flood.enc")).value
            self.assertEqual((result.status, result.total, result.unverified_omitted), (BackupStatus.BACKED_UP, 2, 3))
        # The junk reaches a large backup, and restoring that backup must not protect it for ever.
        await self.app.create_backup("junk.enc")
        token = (await self.app.preview_restore("junk.enc")).value.preview_id
        await self.app.restore_backup("junk.enc", token)
        with patch.object(BackupConfig.__init__, "__defaults__", (20_000, 100_000)):
            result = (await self.app.create_backup("after.enc")).value
            self.assertEqual((result.status, result.total, result.unverified_omitted), (BackupStatus.BACKED_UP, 1, 4))

    async def test_same_device_request_uses_current_bound_device_only(self):
        token = await self.preview_missing()
        from client.recovery.recovery import RecoveryRequestManager
        original = RecoveryRequestManager.execute_same_device_restore
        calls = []
        def observed(manager, account, *args, **kwargs):
            calls.append(account)
            return original(manager, account, *args, **kwargs)
        with patch.object(RecoveryRequestManager, "execute_same_device_restore", observed):
            await self.app.restore_backup("history.enc", token)
        self.assertEqual(calls, [AccountContext(uuid.UUID(ALICE), DEVICE)])

    async def test_cancelled_import_rolls_back_before_commit_and_drain_waits_for_worker(self):
        token = await self.preview_missing()
        entered, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        original = MessageRepository.save_message_in_transaction
        def delayed(repository, *args, **kwargs):
            result = original(repository, *args, **kwargs)
            loop.call_soon_threadsafe(entered.set)
            if not release.wait(5):
                raise AssertionError("fixture worker not released")
            return result
        with patch.object(MessageRepository, "save_message_in_transaction", delayed):
            work = asyncio.create_task(self.app.restore_backup("history.enc", token))
            try:
                await asyncio.wait_for(entered.wait(), 2)
                work.cancel()
                with self.assertRaises((asyncio.CancelledError, StaleOperationError)):
                    await work
                drain = asyncio.create_task(self.app._backups.drain())
                await asyncio.sleep(.02)
                self.assertFalse(drain.done())
            finally:
                release.set()
            await asyncio.wait_for(drain, 2)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 0)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM message_states")[0][0], 0)

    async def test_login_waits_for_old_restore_worker_and_old_scope_transaction_rolls_back(self):
        token = await self.preview_missing()
        entered, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        original = MessageRepository.save_message_in_transaction
        def delayed(repository, *args, **kwargs):
            result = original(repository, *args, **kwargs)
            loop.call_soon_threadsafe(entered.set)
            if not release.wait(5):
                raise AssertionError("fixture worker not released")
            return result
        with patch.object(MessageRepository, "save_message_in_transaction", delayed):
            work = asyncio.create_task(self.app.restore_backup("history.enc", token))
            try:
                await asyncio.wait_for(entered.wait(), 2)
                login = asyncio.create_task(self.app.login(SERVER, "bob", "fixture-password"))
                await asyncio.sleep(.03)
                self.assertFalse(login.done())
            finally:
                release.set()
            with self.assertRaises((asyncio.CancelledError, StaleOperationError)):
                await work
            switched = await asyncio.wait_for(login, 2)
        self.assertNotEqual(switched.context.scope, self.origin.scope)
        self.assertEqual((await self.app.conversations()).value, ())
        self.assertIsNone(MessageRepository(self.app._database, self.origin.scope).get_message(self.identifier))

    async def test_provider_delayed_result_after_logout_cannot_create_backup(self):
        entered, release = asyncio.Event(), asyncio.Event()
        async def delayed(context):
            entered.set()
            try:
                await release.wait()
            except asyncio.CancelledError:
                await release.wait()
            return self.app.fixture_backup_security.keys
        self.app.fixture_backup_security.backup_keys = delayed
        work = asyncio.create_task(self.app.create_backup("late.enc"))
        await asyncio.wait_for(entered.wait(), 2)
        await self.app.logout()
        release.set()
        with self.assertRaises((asyncio.CancelledError, StaleOperationError)):
            await work
        await asyncio.sleep(0)
        self.assertEqual(self.files(), [])
