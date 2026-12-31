import asyncio
import base64
import json
import tempfile
import threading
import unittest
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

from client.application.auth import StaleOperationError
from client.application.context import LoginContext
from client.application.events import FrameReceived
from client.application.messaging_events import MessageHeader, PlaintextReceived
from client.application.receiving import ReceiveService
from client.domain.context import AccountScope
from client.domain.messages import MessageEnvelope
from client.domain.receiving import PROCESSING, UNCERTAIN, ReceiveCompletion, ReceiveStatus
from client.integrations.messaging import MessagingBridgeError
from client.storage.database import LocalDatabase
from client.storage.migrations import LocalDatabaseError
from client.storage.receiving import ReceiveRepository, ReceiveStorageError
from tests.client import test_outbox as fixtures
from tests.client.test_messages import ALICE, BOB
from tests.client.test_messaging_bridge import Sink
from tests.client.test_messaging_bridge_protocol import relay
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER

SECRET = b"receive plaintext exists only in memory"


def incoming(context, *, sequence=1):
    origin = LoginContext(AccountScope(context.scope.server_url, BOB), "fixture-token", device_id=PEER_DEVICE).stamp
    frame = fixtures.prepared(origin, sequence=sequence, peer=context.scope.account_id, recipient=context.device_id)
    data = json.loads(frame.raw_frame)
    data["data"]["ciphertext"] = base64.b64encode(bytes(16 + len(SECRET))).decode()
    return FrameReceived(context, relay(origin, json.dumps(data)))


def envelope(frame):
    return MessageEnvelope.from_message_out(json.loads(frame.raw_frame)["data"])


class FakeVerifier:
    def __init__(self):
        self.calls = 0
        self.error = None
        self.block = False
        self.started, self.release = asyncio.Event(), asyncio.Event()
        self.handler = None
        self.before = None

    def set_incoming_handler(self, handler):
        self.handler = handler

    def clear_incoming_handler(self, handler):
        if self.handler == handler:
            self.handler = None

    async def verify_incoming(self, frame):
        self.calls += 1
        if self.before:
            self.before(frame)
        if self.block:
            self.started.set()
            await self.release.wait()
        if self.error:
            raise self.error
        data = json.loads(frame.raw_frame)["data"]
        header = MessageHeader(data["session_id"], data["sender_id"], data["sender_device_id"], data["recipient_id"],
                               data["recipient_device_id"], data["sequence"], data["type"], data["version"])
        return PlaintextReceived(frame.context, header, SECRET, frame.raw_frame, data["id"], data["created_at"])


class ReceiveTests(unittest.IsolatedAsyncioTestCase):
    async def test_peer_revocation_during_decrypt_drops_late_plaintext_without_cancellation(self):
        self.verifier.block = True
        receiving = asyncio.create_task(self.service.receive(self.frame))
        await asyncio.wait_for(self.verifier.started.wait(), 2)
        self.service.prevent_peer(BOB, PEER_DEVICE)
        draining = asyncio.create_task(self.service.invalidate_peer(BOB, PEER_DEVICE))
        await asyncio.sleep(0)
        self.assertFalse(receiving.done())
        self.assertFalse(draining.done())
        self.verifier.release.set()
        self.assertEqual((await receiving).status, ReceiveStatus.IGNORED)
        await draining
        self.assertFalse(receiving.cancelled())
        self.assertEqual(self.plaintext(), [])
        self.assertEqual(self.service._completions, {})
        self.assertEqual(self.state().last_error_code, PROCESSING)
        self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.IGNORED)
        self.assertEqual(self.verifier.calls, 1)

    async def test_unrelated_revocation_during_decrypt_preserves_verified_delivery(self):
        self.verifier.block = True
        receiving = asyncio.create_task(self.service.receive(self.frame))
        await asyncio.wait_for(self.verifier.started.wait(), 2)
        self.service.prevent_peer(str(uuid4()), str(uuid4()))
        self.verifier.release.set()
        self.assertEqual((await receiving).status, ReceiveStatus.DELIVERED)
        self.assertEqual(self.plaintext()[0].plaintext, SECRET)

    async def test_peer_revocation_discards_retained_post_crypto_completion(self):
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.STATE_SAVE_FAILED)
        self.assertTrue(self.service._completions)
        self.service.prevent_peer(BOB, PEER_DEVICE)
        self.assertEqual(self.service._completions, {})
        await self.service.invalidate_peer(BOB, PEER_DEVICE)
        await self.service.retry_state(self.envelope.id)
        self.assertEqual(self.plaintext(), [])
        self.assertEqual(self.verifier.calls, 1)

    async def asyncSetUp(self):
        self.loop_errors = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, error: self.loop_errors.append(error))
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-receive-")
        self.database = LocalDatabase(Path(self.temporary.name) / "incoming.sqlite3")
        self.context = LoginContext(AccountScope(SERVER, ALICE), "fixture-token", device_id=DEVICE).stamp
        fixtures.seed(self.database, self.context)
        self.repository = ReceiveRepository(self.database, self.context.scope)
        self.verifier, self.sink = FakeVerifier(), Sink()
        self.current = True
        self.service = ReceiveService(self.context, self.repository, self.verifier, is_current=lambda origin: self.current,
                                       event_sink=self.sink)
        self.frame = incoming(self.context)
        self.envelope = envelope(self.frame)

    async def asyncTearDown(self):
        self.verifier.release.set()
        await self.service.close()
        await asyncio.sleep(0)
        self.temporary.cleanup()
        self.assertEqual(self.loop_errors, [])

    def state(self):
        return self.repository.get(DEVICE, self.envelope.id)

    def plaintext(self):
        return [event for event in self.sink.events if isinstance(event, PlaintextReceived)]

    def execute(self, sql):
        with closing(self.database.connect()) as connection:
            with connection:
                return connection.execute(sql).fetchall()

    async def test_pending_and_attempt_marker_precede_crypto_and_final_state_precedes_plaintext(self):
        checked = []

        def before(frame):
            record = self.state()
            self.assertEqual((record.verification_state, record.decryption_state, record.last_error_code), ("pending", "pending", PROCESSING))
            self.assertEqual(self.plaintext(), [])
            checked.append(True)

        self.verifier.before = before
        original = self.sink.publish

        def publish(event):
            if isinstance(event, PlaintextReceived):
                self.assertEqual((self.state().verification_state, self.state().decryption_state), ("verified", "decrypted"))
            original(event)

        self.sink.publish = publish
        result = await self.service.receive(self.frame)
        self.assertEqual(result.status, ReceiveStatus.DELIVERED)
        self.assertEqual(checked, [True])
        self.assertEqual(self.plaintext()[0].plaintext, SECRET)
        self.assertFalse(self.state().is_read)
        self.assertNotIn(SECRET, self.database.path.read_bytes())
        self.assertNotIn(SECRET.decode(), repr(self.sink.events) + repr(self.state()))

    async def test_pending_write_failure_retains_only_ciphertext_and_can_retry_before_crypto(self):
        with patch.object(ReceiveRepository, "stage", side_effect=LocalDatabaseError("private path")):
            result = await self.service.receive(self.frame)
        self.assertEqual(result.status, ReceiveStatus.PENDING_SAVE_FAILED)
        self.assertEqual(self.verifier.calls, 0)
        self.assertIsNone(self.state())
        self.assertEqual((await self.service.retry_pending(self.envelope.id)).status, ReceiveStatus.DELIVERED)
        self.assertEqual(self.verifier.calls, 1)

    async def test_post_crypto_db_failure_retries_state_without_live_decrypt_or_early_delivery(self):
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("private path")):
            result = await self.service.receive(self.frame)
        self.assertEqual(result.status, ReceiveStatus.STATE_SAVE_FAILED)
        self.assertEqual((self.state().verification_state, self.state().last_error_code), ("pending", PROCESSING))
        self.assertEqual(self.plaintext(), [])
        self.assertEqual((await self.service.retry_state(self.envelope.id)).status, ReceiveStatus.DELIVERED)
        self.assertEqual(self.verifier.calls, 1)
        self.assertEqual(len(self.plaintext()), 1)

    async def test_same_input_after_failed_state_write_uses_retained_completion_once(self):
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            await self.service.receive(self.frame)
        self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.DELIVERED)
        self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.DUPLICATE)
        self.assertEqual(self.verifier.calls, 1)
        self.assertEqual(len(self.plaintext()), 1)

    async def test_repeated_db_failure_does_not_duplicate_buffer_or_forget_completed_crypto(self):
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            await self.service.receive(self.frame)
        with patch.object(ReceiveRepository, "stage", side_effect=LocalDatabaseError("fixture")):
            self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.STATE_SAVE_FAILED)
        self.assertEqual(len(self.service._completions), 1)
        self.assertEqual(self.service._inputs, {})
        self.assertEqual((await self.service.retry_state(self.envelope.id)).status, ReceiveStatus.DELIVERED)
        self.assertEqual(self.verifier.calls, 1)

    async def test_restart_without_receipt_never_redecrypts_processing_marker(self):
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            await self.service.receive(self.frame)
        await self.service.close()
        self.service = ReceiveService(self.context, self.repository, self.verifier, is_current=lambda origin: True, event_sink=self.sink)
        self.assertEqual(await self.service.recover_interrupted(), 1)
        self.assertEqual((await self.service.retry_state(self.envelope.id)).status, ReceiveStatus.RECOVERY_REQUIRED)
        self.assertEqual((await self.service.retry_pending(self.envelope.id)).status, ReceiveStatus.RECOVERY_REQUIRED)
        self.assertEqual((self.state().verification_state, self.state().last_error_code), ("pending", UNCERTAIN))
        self.assertEqual(self.verifier.calls, 1)
        self.assertEqual(self.plaintext(), [])

    async def test_cancellation_while_crypto_may_have_committed_requires_recovery(self):
        self.verifier.block = True
        task = asyncio.create_task(self.service.receive(self.frame))
        await asyncio.wait_for(self.verifier.started.wait(), 1)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertEqual(self.state().last_error_code, UNCERTAIN)
        self.verifier.block = False
        self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.verifier.calls, 1)
        self.assertEqual(self.plaintext(), [])

    async def test_cancellation_after_db_commit_retains_receipt_for_idempotent_state_retry(self):
        original = ReceiveRepository.complete
        committed, finished, release = asyncio.Event(), asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()

        def delayed(repository, *args):
            try:
                result = original(repository, *args)
                loop.call_soon_threadsafe(committed.set)
                if not release.wait(2):
                    raise RuntimeError("fixture not released")
                return result
            finally:
                loop.call_soon_threadsafe(finished.set)

        with patch.object(ReceiveRepository, "complete", delayed):
            task = asyncio.create_task(self.service.receive(self.frame))
            try:
                await asyncio.wait_for(committed.wait(), 1)
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
            await asyncio.wait_for(finished.wait(), 1)
        self.assertEqual(self.state().verification_state, "verified")
        self.assertEqual(self.plaintext(), [])
        self.assertEqual((await self.service.retry_state(self.envelope.id)).status, ReceiveStatus.DELIVERED)
        self.assertEqual(self.verifier.calls, 1)
        self.assertEqual(len(self.plaintext()), 1)

    async def test_buffer_limit_leaves_next_ciphertext_pending_without_crypto_until_room_exists(self):
        self.service._limit = 1
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            await self.service.receive(self.frame)
        second = incoming(self.context, sequence=2)
        self.assertEqual((await self.service.receive(second)).status, ReceiveStatus.BUFFER_FULL)
        second_id = envelope(second).id
        self.assertIsNone(self.repository.get(DEVICE, second_id).last_error_code)
        self.assertEqual(self.verifier.calls, 1)
        await self.service.retry_state(self.envelope.id)
        self.assertEqual((await self.service.retry_pending(second_id)).status, ReceiveStatus.DELIVERED)
        self.assertEqual(self.verifier.calls, 2)

    async def test_archive_capture_requires_authenticated_receive_and_committed_state(self):
        from unittest.mock import Mock, AsyncMock

        archive = Mock()
        archive.commit = AsyncMock()
        self.service._archive = archive
        for index, reason in enumerate(("missing_keys", "authentication_failed", "replay_rejected")):
            self.verifier.error = MessagingBridgeError("protocol", reason=reason)
            await self.service.receive(incoming(self.context, sequence=index + 2))
        archive.received.assert_not_called()
        archive.commit.assert_not_awaited()
        self.verifier.error = None
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.STATE_SAVE_FAILED)
        archive.received.assert_called_once()
        archive.commit.assert_not_awaited()
        await self.service.receive(self.frame)
        await self.service.receive(self.frame)
        archive.commit.assert_awaited_once_with(archive.received.return_value, self.envelope)

    async def test_protocol_failure_categories_are_persisted_without_plaintext_or_retries(self):
        for index, (reason, status, verification) in enumerate((
                ("missing_keys", ReceiveStatus.MISSING_KEYS, "missing_key"),
                ("authentication_failed", ReceiveStatus.REJECTED, "rejected"),
                ("replay_rejected", ReceiveStatus.REPLAY_REJECTED, "rejected"))):
            frame = incoming(self.context, sequence=index + 1)
            self.verifier.error = MessagingBridgeError("protocol", reason=reason)
            self.assertEqual((await self.service.receive(frame)).status, status)
            self.assertEqual(self.repository.get(DEVICE, envelope(frame).id).verification_state, verification)
            self.assertEqual((await self.service.receive(frame)).status, status)
        self.assertEqual(self.verifier.calls, 3)
        self.assertEqual(self.plaintext(), [])

    async def test_unreturned_adapter_result_is_uncertain_not_a_verification_success(self):
        self.verifier.error = MessagingBridgeError("adapter")
        self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.RECOVERY_REQUIRED)
        self.assertEqual((self.state().verification_state, self.state().last_error_code), ("pending", UNCERTAIN))
        self.assertEqual((await self.service.retry_pending(self.envelope.id)).status, ReceiveStatus.RECOVERY_REQUIRED)
        self.assertEqual(self.verifier.calls, 1)

    async def test_same_server_id_conflict_is_not_decrypted_or_written_over(self):
        await self.service.receive(self.frame)
        changed = json.loads(self.frame.raw_frame)
        changed["data"]["nonce"] = base64.b64encode(bytes([1]) * 12).decode()
        result = await self.service.receive(FrameReceived(self.context, json.dumps(changed)))
        self.assertEqual(result.status, ReceiveStatus.CONFLICT)
        self.assertEqual(self.verifier.calls, 1)
        self.assertEqual(self.state().envelope, self.envelope)

    async def test_foreign_or_stale_frame_never_reaches_storage_or_crypto(self):
        with self.assertRaises(StaleOperationError):
            await self.service.receive(FrameReceived(replace(self.context, device_id=PEER_DEVICE), self.frame.raw_frame))
        foreign = json.loads(self.frame.raw_frame)
        foreign["data"]["recipient_device_id"] = PEER_DEVICE
        with patch.object(ReceiveRepository, "stage", side_effect=AssertionError("foreign frame persisted")):
            self.assertEqual((await self.service.receive(FrameReceived(self.context, json.dumps(foreign)))).status, ReceiveStatus.IGNORED)
        self.assertEqual(self.verifier.calls, 0)

    async def test_account_change_during_crypto_drops_plaintext_and_cannot_claim_success(self):
        self.verifier.block = True
        task = asyncio.create_task(self.service.receive(self.frame))
        await asyncio.wait_for(self.verifier.started.wait(), 1)
        self.current = False
        self.verifier.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertEqual(self.plaintext(), [])
        self.assertEqual((self.state().verification_state, self.state().last_error_code), ("pending", PROCESSING))
        self.assertEqual(self.service._completions, {})

    async def test_plaintext_delivery_exception_is_not_retried_as_a_second_delivery(self):
        original = self.sink.publish

        def ambiguous(event):
            original(event)
            if isinstance(event, PlaintextReceived):
                raise RuntimeError("private queue failure")

        self.sink.publish = ambiguous
        self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.DELIVERY_UNCERTAIN)
        self.assertEqual((await self.service.receive(self.frame)).status, ReceiveStatus.DUPLICATE)
        self.assertEqual(len(self.plaintext()), 1)
        self.assertEqual(self.verifier.calls, 1)

    async def test_read_state_and_ciphertext_are_preserved_by_completion_and_duplicate_input(self):
        self.repository.stage(DEVICE, self.envelope)
        self.execute("UPDATE message_states SET is_read=1")
        await self.service.receive(self.frame)
        await self.service.receive(self.frame)
        self.assertTrue(self.state().is_read)
        self.assertEqual(self.state().envelope, self.envelope)
        self.assertNotIn(SECRET, self.database.path.read_bytes())

    async def test_atomic_pending_insert_rolls_back_on_state_failure_and_claims_cannot_repeat(self):
        self.execute("CREATE TRIGGER reject_pending BEFORE INSERT ON message_states BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(ReceiveStorageError):
            self.repository.stage(DEVICE, self.envelope)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 0)
        self.execute("DROP TRIGGER reject_pending")
        self.repository.stage(DEVICE, self.envelope)
        self.assertTrue(self.repository.claim(DEVICE, self.envelope))
        self.assertFalse(self.repository.claim(DEVICE, self.envelope))
        self.assertEqual(self.state().last_error_code, PROCESSING)

    async def test_wrong_scope_or_device_cannot_read_or_complete_receive_record(self):
        self.repository.stage(DEVICE, self.envelope)
        self.assertIsNone(self.repository.get(PEER_DEVICE, self.envelope.id))
        foreign = ReceiveRepository(self.database, AccountScope("https://other.example.test", ALICE))
        self.assertIsNone(foreign.get(DEVICE, self.envelope.id))
        with self.assertRaises(ReceiveStorageError):
            self.repository.complete(PEER_DEVICE, self.envelope, ReceiveCompletion.VERIFIED)
        self.assertEqual(self.state().verification_state, "pending")

    async def test_close_detaches_handler_and_discards_pending_plaintext_completion(self):
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            await self.service.receive(self.frame)
        self.assertTrue(self.service._completions)
        await self.service.close()
        self.assertEqual(self.service._completions, {})
        self.assertIsNone(self.verifier.handler)
