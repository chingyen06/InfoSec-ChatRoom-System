import asyncio
import tempfile
import unittest
import uuid
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError, LoginContext
from client.application.outbox import OutboxService, SendStatus
from client.application.revocation_policy import RevocationBlocked
from client.domain.context import AccountScope
from client.storage.database import LocalDatabase
from client.storage.migrations import LocalDatabaseError
from client.storage.outbox import OutboxConflictError, OutboxRepository, OutboxState
from client.transport.websocket_backend import WebSocketFailure
from tests.client import test_outbox as fixtures
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER, SESSION


class FakeMessenger:
    def __init__(self, context, repository):
        self.context, self.repository = context, repository
        self.encryptions = 0
        self.sent, self.replayed = [], []
        self.prepared = []
        self.fail_write = False
        self.block_write = self.block_prepare = False
        self.started, self.release = asyncio.Event(), asyncio.Event()

    async def prepare_message(self, **intent):
        self.encryptions += 1
        if self.block_prepare:
            self.started.set()
            await self.release.wait()
        frame = fixtures.prepared(self.context, sequence=self.encryptions, session=intent["session_id"],
                                   peer=intent["peer_user_id"], recipient=intent["peer_device_id"])
        self.prepared.append(frame)
        return frame

    async def _write(self, frame, destination):
        # Inspect durable state from a separate connection at the wire boundary.
        matches = [row for row in self.saved_rows() if row["frame_json"] == frame.raw_frame]
        assert len(matches) == 1 and matches[0]["state"] == "sending" and matches[0]["attempt_count"] >= 1
        destination.append(frame)
        if self.block_write:
            self.started.set()
            await self.release.wait()
        if self.fail_write:
            raise WebSocketFailure("send_unknown")

    def saved_rows(self):
        connection = self.repository.database.connect()
        try:
            return list(connection.execute("SELECT * FROM outbox"))
        finally:
            connection.close()

    async def send_prepared(self, frame):
        await self._write(frame, self.sent)

    async def replay_prepared(self, frame):
        await self._write(frame, self.replayed)


class OutboxSendTests(unittest.IsolatedAsyncioTestCase):
    async def test_peer_revocation_during_prepare_discards_late_result_without_cancelling_crypto(self):
        self.messenger.block_prepare = True
        sending = asyncio.create_task(self.send())
        await asyncio.wait_for(self.messenger.started.wait(), 2)
        self.service.prevent_peer(BOB, PEER_DEVICE)
        draining = asyncio.create_task(self.service.invalidate_peer(BOB, PEER_DEVICE))
        await asyncio.sleep(0)
        self.assertFalse(sending.done())
        self.assertFalse(draining.done())
        self.messenger.release.set()
        with self.assertRaises(RevocationBlocked):
            await sending
        await draining
        self.assertFalse(sending.cancelled())
        self.assertEqual((self.service._unsaved, self.service._pending_archive, self.messenger.sent), ({}, {}, []))
        self.assertIsNone(self.repository.get(self.local_id, DEVICE))

    async def test_unrelated_revocation_preserves_inflight_send_and_only_cancels_target_timer(self):
        self.messenger.block_prepare = True
        sending = asyncio.create_task(self.send())
        await asyncio.wait_for(self.messenger.started.wait(), 2)
        self.service.prevent_peer(str(uuid.uuid4()), str(uuid.uuid4()))
        self.messenger.release.set()
        result = await sending
        self.assertEqual(result.status, SendStatus.AWAITING_CONFIRMATION)
        timer = self.service._timers[self.local_id]
        self.service.prevent_peer(str(uuid.uuid4()), str(uuid.uuid4()))
        self.assertIs(self.service._timers[self.local_id], timer)
        before = self.repository.get(self.local_id, DEVICE)
        self.service.prevent_peer(BOB, PEER_DEVICE)
        self.assertNotIn(self.local_id, self.service._timers)
        with self.assertRaises(RevocationBlocked):
            await self.service.retry(self.local_id)
        after = self.repository.get(self.local_id, DEVICE)
        self.assertEqual((before.frame_json, before.attempt_count, before.state),
                         (after.frame_json, after.attempt_count, after.state))

    async def asyncSetUp(self):
        self.loop_errors = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, error: self.loop_errors.append(error))
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-outbox-send-")
        self.database = LocalDatabase(Path(self.temporary.name) / "outbox.sqlite3")
        self.context = LoginContext(AccountScope(SERVER, ALICE), "fixture-token", device_id=DEVICE).stamp
        fixtures.seed(self.database, self.context)
        self.repository = OutboxRepository(self.database, self.context.scope)
        self.messenger = FakeMessenger(self.context, self.repository)
        self.current = True
        self.service = OutboxService(self.context, self.repository, self.messenger, is_current=lambda origin: self.current,
                                     confirmation_timeout=.08)
        self.local_id = str(uuid.uuid4())

    async def asyncTearDown(self):
        self.messenger.release.set()
        await self.service.close()
        await asyncio.sleep(0)
        self.temporary.cleanup()
        self.assertEqual(self.loop_errors, [])

    async def send(self, local_id=None):
        return await self.service.send(local_id=local_id or self.local_id, session_id=SESSION,
                                        peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"plaintext never stored")

    async def until(self, predicate):
        async def poll():
            while not predicate():
                await asyncio.sleep(.002)
        await asyncio.wait_for(poll(), 2)

    async def test_ciphertext_and_attempt_are_durable_before_first_write_but_not_server_stored(self):
        result = await self.send()
        self.assertEqual((result.status, result.state, result.attempt_count), (SendStatus.AWAITING_CONFIRMATION, OutboxState.SENDING, 1))
        self.assertEqual(self.messenger.encryptions, 1)
        self.assertEqual(self.messenger.sent[0].raw_frame, self.repository.get(self.local_id, DEVICE).frame_json)
        self.assertNotIn(b"plaintext never stored", self.database.path.read_bytes())
        self.assertNotIn("ciphertext", repr(result))

    async def test_db_failure_after_encrypt_retries_original_ciphertext_without_new_sequence(self):
        with patch.object(OutboxRepository, "enqueue", side_effect=LocalDatabaseError("fixture private detail")):
            result = await self.send()
        self.assertEqual(result.status, SendStatus.LOCAL_SAVE_FAILED)
        self.assertIsNone(self.repository.get(self.local_id, DEVICE))
        self.assertEqual(self.messenger.sent, [])
        original = self.messenger.prepared[0]
        retried = await self.service.retry(self.local_id)
        self.assertEqual(retried.status, SendStatus.AWAITING_CONFIRMATION)
        self.assertEqual(self.messenger.encryptions, 1)
        self.assertEqual(self.messenger.replayed[0].raw_frame, original.raw_frame)

    async def test_db_unavailable_before_encryption_does_not_allocate_sequence(self):
        with patch.object(OutboxRepository, "get", side_effect=LocalDatabaseError("fixture")):
            result = await self.send()
        self.assertEqual(result.status, SendStatus.STORAGE_UNAVAILABLE)
        self.assertEqual(self.messenger.encryptions, 0)
        self.assertEqual(self.messenger.sent, [])

    async def test_failed_enqueue_does_not_roll_back_sequence_for_later_intent(self):
        with patch.object(OutboxRepository, "enqueue", side_effect=LocalDatabaseError("fixture")):
            await self.send()
        second_id = str(uuid.uuid4())
        await self.send(second_id)
        self.assertEqual(self.repository.get(second_id, DEVICE).sequence, 2)
        self.assertEqual(self.messenger.encryptions, 2)

    async def test_claim_write_failure_keeps_pending_ciphertext_and_never_calls_socket(self):
        with patch.object(OutboxRepository, "claim", side_effect=LocalDatabaseError("fixture")):
            result = await self.send()
        self.assertEqual((result.status, result.state), (SendStatus.STATE_SAVE_FAILED, OutboxState.PENDING))
        self.assertEqual(self.messenger.sent, [])
        await self.service.retry(self.local_id)
        self.assertEqual(self.messenger.encryptions, 1)

    async def test_uncertain_socket_write_resends_identical_frame_and_increments_attempt_only(self):
        self.messenger.fail_write = True
        first = await self.send()
        self.assertEqual((first.status, first.state), (SendStatus.RESULT_UNKNOWN, OutboxState.UNKNOWN))
        self.messenger.fail_write = False
        second = await self.service.retry(self.local_id)
        self.assertEqual(second.attempt_count, 2)
        self.assertEqual(self.messenger.encryptions, 1)
        self.assertEqual(self.messenger.sent[0].raw_frame, self.messenger.replayed[0].raw_frame)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).sequence, 1)

    async def test_confirmation_timeout_marks_unknown_without_automatic_resend(self):
        await self.send()
        await self.until(lambda: self.repository.get(self.local_id, DEVICE).state == OutboxState.UNKNOWN)
        row = self.repository.get(self.local_id, DEVICE)
        self.assertEqual((row.last_error_code, row.attempt_count), ("confirmation_timeout", 1))
        self.assertEqual(len(self.messenger.sent), 1)
        self.assertEqual(self.messenger.replayed, [])

    async def test_same_session_intent_remains_pending_while_one_result_is_unconfirmed(self):
        await self.send()
        second_id = str(uuid.uuid4())
        result = await self.send(second_id)
        self.assertEqual((result.status, result.state, result.attempt_count), (SendStatus.QUEUE_BLOCKED, OutboxState.PENDING, 0))
        self.assertEqual(len(self.messenger.sent), 1)
        self.assertEqual(self.repository.get(second_id, DEVICE).sequence, 2)

    async def test_duplicate_intent_rejected_before_encrypting_different_plaintext(self):
        await self.send()
        with self.assertRaises(OutboxConflictError):
            await self.service.send(local_id=self.local_id, session_id=SESSION, peer_user_id=BOB,
                                     peer_device_id=PEER_DEVICE, plaintext=b"different text")
        self.assertEqual(self.messenger.encryptions, 1)

    async def test_cancellation_during_write_preserves_ciphertext_and_unknown_state(self):
        self.messenger.block_write = True
        task = asyncio.create_task(self.send())
        await asyncio.wait_for(self.messenger.started.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        row = self.repository.get(self.local_id, DEVICE)
        self.assertEqual((row.state, row.attempt_count), (OutboxState.UNKNOWN, 1))
        self.assertEqual(row.frame_json, self.messenger.sent[0].raw_frame)

    async def test_state_write_failure_remains_unconfirmed_and_explicit_recovery_is_safe(self):
        self.messenger.fail_write = True
        with patch.object(OutboxRepository, "mark_unknown", side_effect=LocalDatabaseError("fixture")):
            result = await self.send()
        self.assertEqual((result.status, result.state), (SendStatus.STATE_SAVE_FAILED, OutboxState.SENDING))
        self.assertEqual(await self.service.recover_interrupted(), 1)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).state, OutboxState.UNKNOWN)
        self.assertEqual(len(self.messenger.sent), 1)

    async def test_restart_rebinds_original_ciphertext_to_new_login_without_encrypting(self):
        await self.send()
        original = self.repository.get(self.local_id, DEVICE)
        await self.service.close()
        new_context = replace(self.context, login_id=str(uuid.uuid4()))
        messenger = FakeMessenger(new_context, self.repository)
        service = OutboxService(new_context, OutboxRepository(LocalDatabase(self.database.path), self.context.scope),
                                messenger, is_current=lambda origin: origin == new_context)
        try:
            self.assertEqual(await service.recover_interrupted(), 1)
            await service.retry(self.local_id)
            self.assertEqual(messenger.encryptions, 0)
            self.assertEqual(messenger.replayed[0].context, new_context)
            self.assertEqual(messenger.replayed[0].raw_frame, original.frame_json)
        finally:
            await service.close()

    async def test_changed_account_cannot_accept_late_prepared_frame(self):
        self.messenger.block_prepare = True
        task = asyncio.create_task(self.send())
        await asyncio.wait_for(self.messenger.started.wait(), 1)
        self.current = False
        self.messenger.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertIsNone(self.repository.get(self.local_id, DEVICE))
        self.assertEqual(self.messenger.sent, [])

    async def test_changed_account_during_write_cannot_publish_success_for_new_login(self):
        self.messenger.block_write = True
        task = asyncio.create_task(self.send())
        await asyncio.wait_for(self.messenger.started.wait(), 1)
        self.current = False
        self.messenger.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertEqual(self.repository.get(self.local_id, DEVICE).state, OutboxState.SENDING)

    async def test_foreign_sender_cannot_retry_or_reencrypt_an_existing_item(self):
        await self.send()
        foreign = replace(self.context, device_id=PEER_DEVICE)
        service = OutboxService(foreign, self.repository, self.messenger, is_current=lambda origin: True)
        try:
            with self.assertRaises(ApplicationContractError):
                await service.retry(self.local_id)
        finally:
            await service.close()
        self.assertEqual(self.messenger.encryptions, 1)

    async def test_unconfirmed_retry_does_not_send_again_until_timeout_or_recovery(self):
        await self.send()
        result = await self.service.retry(self.local_id)
        self.assertEqual(result.status, SendStatus.AWAITING_CONFIRMATION)
        self.assertEqual(result.attempt_count, 1)
        self.assertEqual(self.messenger.replayed, [])


if __name__ == "__main__":
    unittest.main()
