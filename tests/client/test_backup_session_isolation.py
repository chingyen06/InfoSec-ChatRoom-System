"""P2 backup operations preserve a running real messaging session and Outbox."""

import tempfile
import unittest
import uuid
from contextlib import closing

from client.application.backups import BackupStatus
from client.application.messaging_events import PlaintextReceived
from client.config import ClientSettings
from client.storage.messages import MessageRepository
from client.storage.outbox import OutboxRepository, OutboxState
from tests.client.backup_fixtures import FixtureBackupSecurity
from tests.client.chat_fixtures import ChatApplication
from tests.client.test_messages import BOB, message_out
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER, SESSION


class BackupSessionIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-backup-session-")
        self.addCleanup(self.temporary.cleanup)
        self.backup_security = FixtureBackupSecurity()
        self.app = ChatApplication(
            ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.temporary.name),
            backup_security_provider=self.backup_security,
        )
        self.addAsyncCleanup(self.app.logout)
        await self.app.login(SERVER, "alice", "fixture-password")
        await self.app.initialize_device()
        await self.app.chat_connect()
        progress = await self.app.chat_handshake("bob", PEER_DEVICE)
        self.sid = progress.value.value.session.session_id
        await self.app.harness.until(lambda: all(
            any(item.state == "active" and item.session_id == self.sid for item in owner.session_snapshots())
            for owner in (self.app._messaging, self.app.harness.b)
        ))
        self.context = self.app._auth.current_session.context.stamp
        self.outbox = OutboxRepository(self.app._database, self.context.scope)
        self.messages = MessageRepository(self.app._database, self.context.scope)
        self.archived = message_out(session_id=SESSION)
        self.messages.save_message(self.archived)
        self.first_id = await self.send("before backup")

    async def send(self, text):
        local_id = str(uuid.uuid4())
        result = await self.app.chat_send(local_id=local_id, session_id=self.sid,
                                         peer_user_id=BOB, peer_device_id=PEER_DEVICE, text=text)
        self.assertEqual(result.context, self.context)
        await self.app.harness.until(lambda: self.outbox.get(local_id, DEVICE).state == OutboxState.STORED)
        await self.app.harness.until(lambda: any(isinstance(event, PlaintextReceived) and event.plaintext == text.encode()
                                                for event in self.app.harness.sinks[1].events))
        return local_id

    async def snapshot(self):
        view = (await self.app.chat_updates()).value.view
        info = self.app.security.adapters[-1].get_session_info(self.sid)
        return (view.runtime_id, self.app._messaging.session_snapshots(),
                (info.session_id, info.state, info.sent_count, info.highest_received_sequence),
                self.outbox.get(self.first_id, DEVICE))

    async def assert_messaging_continues(self, before):
        self.assertEqual(await self.snapshot(), before)
        second = self.outbox.get(await self.send("after backup operation"), DEVICE)
        self.assertEqual((second.session_id, second.sequence), (self.sid, 2))
        self.assertEqual(self.app.security.adapters[-1].get_session_info(self.sid).sent_count, 2)

    async def test_preview_and_restore_insert_archived_ciphertext_without_replacing_session_or_outbox(self):
        before = await self.snapshot()
        self.assertEqual((await self.app.create_backup("session.enc")).value.status, BackupStatus.BACKED_UP)
        with closing(self.app._database.connect()) as database:
            with database:
                database.execute("DELETE FROM envelopes WHERE message_id=?", (self.archived["id"],))
        preview = (await self.app.preview_restore("session.enc")).value
        self.assertEqual(preview.status, BackupStatus.PREVIEW_READY)
        self.assertIsNone(self.messages.get_message(self.archived["id"]))
        self.assertEqual(await self.snapshot(), before)
        restored = (await self.app.restore_backup("session.enc", preview.preview_id)).value
        self.assertEqual((restored.status, restored.inserted), (BackupStatus.RESTORED, 1))
        self.assertEqual(self.messages.get_message(self.archived["id"]).to_message_out(), self.archived)
        await self.assert_messaging_continues(before)

    async def test_wrong_backup_key_does_not_retire_session_or_change_the_next_message_sequence(self):
        before = await self.snapshot()
        self.assertEqual((await self.app.create_backup("invalid.enc")).value.status, BackupStatus.BACKED_UP)
        self.backup_security.keys.register_key(self.context.scope.account_id, "test-backup-key", bytes(32))
        preview = (await self.app.preview_restore("invalid.enc")).value
        self.assertEqual(preview.status, BackupStatus.INTEGRITY_FAILED)
        self.assertIsNone(preview.preview_id)
        await self.assert_messaging_continues(before)
