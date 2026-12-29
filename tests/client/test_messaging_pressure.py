"""Synthetic input pressure in an isolated runtime; no live-service traffic."""

import asyncio
import json
import unittest
import uuid
from contextlib import closing
from dataclasses import replace
from unittest.mock import patch

from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError
from client.application.diagnostic_events import DiagnosticKind, DiagnosticSummary, MAX_DIAGNOSTIC_COUNT
from client.application.directory import DirectoryService
from client.application.echo_events import EchoOutcome
from client.application.events import FailureCode, FrameReceived, OperationFailed
from client.application.handshake_events import HandshakeFailure, HandshakeIssue
from client.application.lifecycle import ContentStatus, LifecycleStatus, MessagingLifecycle
from client.application.messaging_events import RemoteNotice
from client.application.receive_events import ReceiveOutcome
from client.domain.echo import EchoStatus
from client.domain.receiving import ReceiveStatus
from client.protocol.canonical import MAX_JSON_BYTES
from client.storage.outbox import OutboxRepository, OutboxState
from tests.client.test_lifecycle import LifecycleFixture, SECRET
from tests.client.test_messages import BOB
from tests.client.test_messaging_bridge_protocol import relay
from tests.client.test_schema_v2 import PEER_DEVICE


class MessagingPressureTests(LifecycleFixture, unittest.IsolatedAsyncioTestCase):
    async def limit(self, value):
        await self.owner.close()
        self.owner = MessagingLifecycle(self.auth, self.database, DirectoryService(self.auth, self.database),
            identity_provider=self.identity, security_provider=self.security, transport_factory=self.make_wire,
            rejection_limit=value)

    async def until(self, predicate):
        async def poll():
            while not predicate():
                await asyncio.sleep(.001)
        await asyncio.wait_for(poll(), 5)

    async def invalid_frames(self, count):
        for _ in range(count):
            await self.wires[-1].queue.put(FrameReceived(self.context, "{"))

    async def test_repeated_invalid_input_is_counted_without_filling_the_event_queue(self):
        await self.limit(64)
        await self.start()
        self.owner.drain_events()
        run = self.owner._run
        await self.invalid_frames(20)
        await self.until(lambda: run.rejected == 20)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        self.assertEqual(len(run.events), 1)
        events = self.owner.drain_events()
        self.assertEqual(sum(isinstance(event, EchoOutcome) for event in events), 1)
        summary, = (event for event in events if isinstance(event, DiagnosticSummary))
        self.assertEqual(summary.counts, ((DiagnosticKind.ECHO, 19),))
        self.assertEqual(run.diagnostic_omitted, {})
        self.assertEqual(run.rejected, 20)
        with closing(self.database.connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM envelopes").fetchone()[0], 0)

    async def test_rejection_budget_stops_reader_clears_state_and_can_restart(self):
        await self.limit(16)
        sid = await self.establish()
        message_id = await self.peer_message(sid)
        self.assertEqual((await self.owner.local_content(message_id)).value.plaintext, SECRET)
        old, runtime = self.owner._run, self.owner.view.runtime_id
        await self.invalid_frames(300)
        await self.until(lambda: self.owner.view.status == LifecycleStatus.OVERLOADED)
        self.assertIsNone(self.owner._run)
        self.assertFalse(old.alive)
        self.assertEqual(old.rejected, 16)
        self.assertFalse(old.events or old.plaintext or old.diagnostic_seen or old.diagnostic_omitted)
        await self.owner.drain_retired()
        self.assertTrue(old.handshake._closed)
        self.assertEqual((await self.owner.local_content(message_id)).value.status, ContentStatus.MISSING_KEYS)
        with closing(self.database.connect()) as db:
            self.assertEqual(db.execute("SELECT is_read FROM message_states WHERE message_id=?", (message_id,)).fetchone()[0], 0)
        await self.start()
        self.assertNotEqual(self.owner.view.runtime_id, runtime)
        self.assertEqual(self.owner._run.rejected, 0)
        progress = await self.owner.handshake("bob", self.harness.b.context.device_id)
        await self.until(lambda: any(event.session.session_id == progress.session.session_id
            and event.session.state == "active" for event in self.collect() if hasattr(event, "session")))
        await self.peer_message(progress.session.session_id)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        self.assertEqual(len(self.wires), 2)

    async def test_ui_drain_and_unverified_ack_do_not_reset_the_rejection_budget(self):
        await self.limit(4)
        await self.start()
        run = self.owner._run
        for count in range(1, 4):
            run.publish(EchoOutcome(self.context, EchoStatus.INVALID))
            run.publish(RemoteNotice(self.context, "key_exchange_ack", None, None, None))
            self.owner.drain_events()
            self.assertEqual(run.rejected, count)
        with self.assertRaises(StaleOperationError):
            run.publish(EchoOutcome(self.context, EchoStatus.INVALID))
        self.assertEqual(self.owner.view.status, LifecycleStatus.OVERLOADED)

    async def test_missing_keys_and_deferred_receipts_are_retained_but_also_bounded(self):
        await self.limit(7)
        await self.start()
        self.owner.drain_events()
        run = self.owner._run
        events = tuple(ReceiveOutcome(self.context, status, str(uuid.uuid4())) for status in (
            ReceiveStatus.MISSING_KEYS, ReceiveStatus.RECOVERY_REQUIRED, ReceiveStatus.DELIVERY_UNCERTAIN,
            ReceiveStatus.BUFFER_FULL, ReceiveStatus.PENDING_SAVE_FAILED, ReceiveStatus.STATE_SAVE_FAILED))
        for event in events:
            run.publish(event)
        self.assertEqual(self.owner.drain_events(), events)
        with self.assertRaises(StaleOperationError):
            run.publish(events[0])
        self.assertEqual(self.owner.view.status, LifecycleStatus.OVERLOADED)

    async def test_valid_encrypted_message_survives_interleaved_invalid_input(self):
        await self.limit(16)
        sid = await self.establish()
        run = self.owner._run
        await self.invalid_frames(3)
        await self.until(lambda: run.rejected == 3)
        message_id = await self.peer_message(sid)
        self.assertEqual((await self.owner.local_content(message_id)).value.plaintext, SECRET)
        await self.invalid_frames(2)
        await self.until(lambda: run.rejected == 5)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        self.assertEqual((await self.owner.local_content(message_id)).value.plaintext, SECRET)

    async def test_identified_rejections_and_successful_echoes_are_not_folded(self):
        await self.start()
        self.owner.drain_events()
        run = self.owner._run
        events = []
        for _ in range(2):
            events.append(ReceiveOutcome(self.context, ReceiveStatus.REJECTED, str(uuid.uuid4())))
            events.append(EchoOutcome(self.context, EchoStatus.MISMATCH, str(uuid.uuid4())))
            events.append(EchoOutcome(self.context, EchoStatus.CONFIRMED, str(uuid.uuid4()), str(uuid.uuid4())))
        for event in events:
            run.publish(event)
        self.assertEqual(self.owner.drain_events(), tuple(events))
        self.assertEqual(run.rejected, 4)

    async def test_unsigned_notices_use_fixed_categories_and_saturating_counts(self):
        await self.start()
        self.owner.drain_events()
        run = self.owner._run
        for index in range(MAX_DIAGNOSTIC_COUNT + 10):
            run.publish(RemoteNotice(self.context, "error", None, None, "untrusted-" + str(index)))
        self.assertEqual(len(run.events), 1)
        self.assertEqual(run.diagnostic_omitted, {DiagnosticKind.REMOTE_ERROR: MAX_DIAGNOSTIC_COUNT})
        self.assertEqual(run.rejected, 0)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        events = self.owner.drain_events()
        self.assertEqual(len(events), 2)
        self.assertIsInstance(events[-1], DiagnosticSummary)
        self.assertNotIn("untrusted", repr(events[-1]))

    async def test_ack_and_peer_unavailable_do_not_hide_the_first_remote_error(self):
        await self.start()
        self.owner.drain_events()
        events = (RemoteNotice(self.context, "key_exchange_ack", None, None, None),
                  HandshakeIssue(self.context, HandshakeFailure.PEER_UNAVAILABLE),
                  RemoteNotice(self.context, "error", None, None, "device_offline"))
        for event in events:
            self.owner._run.publish(event)
        self.assertEqual(self.owner.drain_events(), events)
        self.assertEqual(self.owner._run.rejected, 0)

    async def test_critical_queue_saturation_stops_explicitly_without_recursive_publish(self):
        await self.start()
        self.owner.drain_events()
        run = self.owner._run
        event = OperationFailed(self.context, FailureCode.STORAGE_FAILED)
        for _ in range(256):
            run.publish(event)
        self.assertEqual(len(run.events), 256)
        with self.assertRaises(StaleOperationError):
            run.publish(event)
        self.assertEqual(self.owner.view.status, LifecycleStatus.OVERLOADED)
        self.assertFalse(run.events)
        await self.owner.drain_retired()
        self.assertEqual(self.owner._failed, [])

    async def test_authentication_failure_takes_priority_over_a_full_queue(self):
        await self.start()
        self.owner.drain_events()
        run = self.owner._run
        for _ in range(256):
            run.publish(OperationFailed(self.context, FailureCode.STORAGE_FAILED))
        run.publish(OperationFailed(self.context, FailureCode.AUTHENTICATION_REQUIRED))
        self.assertEqual(self.owner.view.status, LifecycleStatus.REAUTH_REQUIRED)
        self.assertIsNone(self.auth.current_session)
        self.assertFalse(run.events)

    async def test_stale_context_cannot_consume_current_budget_or_fill_queue(self):
        await self.start()
        run = self.owner._run
        old = replace(self.context, login_id=str(uuid.uuid4()))
        before = tuple(run.events)
        for _ in range(300):
            run.publish(EchoOutcome(old, EchoStatus.INVALID))
        self.assertEqual(run.rejected, 0)
        self.assertEqual(tuple(run.events), before)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)

    async def test_deep_and_oversized_payloads_never_reach_crypto_or_storage(self):
        await self.limit(16)
        await self.start()
        run = self.owner._run
        core = self.security.adapters[-1]
        raw = ("[" * 40 + "0" + "]" * 40, "[" * 2000 + "0" + "]" * 2000,
               "x" * (MAX_JSON_BYTES + 1))
        with patch.object(core, "receive_frame", side_effect=AssertionError("Malformed data reached crypto")) as receive:
            for frame in raw:
                await self.wires[-1].queue.put(FrameReceived(self.context, frame))
            await self.until(lambda: run.rejected == len(raw))
            receive.assert_not_called()
        with closing(self.database.connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM envelopes").fetchone()[0], 0)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)

    async def test_invalid_signature_attempts_are_bounded_before_more_rows_are_saved(self):
        await self.limit(8)
        sid = await self.establish()
        run = self.owner._run
        peer = self.harness.b
        frames = []
        for _ in range(30):
            frame = await peer.prepare_message(session_id=sid, peer_user_id=self.context.scope.account_id,
                peer_device_id=self.context.device_id, plaintext=b"synthetic rejected content")
            data = json.loads(relay(peer.context, frame.raw_frame))
            data["data"]["signature"] = "A" * 86 + "=="
            frames.append(FrameReceived(self.context, json.dumps(data)))
        for frame in frames:
            await self.wires[-1].queue.put(frame)
        await self.until(lambda: self.wires[-1].queue.empty() and run.sender_rejections == {(BOB, PEER_DEVICE): 8})
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        self.assertEqual(run.rejected, 0)
        self.assertFalse(run.plaintext)
        with closing(self.database.connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM envelopes").fetchone()[0], 8)
            self.assertEqual(db.execute("SELECT COUNT(*) FROM message_states WHERE is_read<>0").fetchone()[0], 0)

    async def test_unconfirmed_outbox_survives_overload_without_false_confirmation_or_resend(self):
        await self.limit(8)
        sid = await self.establish()
        identifier = str(uuid.uuid4())
        peer = self.harness.b.context
        await self.owner.send(local_id=identifier, session_id=sid, peer_user_id=peer.scope.account_id,
                              peer_device_id=peer.device_id, plaintext=SECRET)
        repository = OutboxRepository(self.database, self.context.scope)
        before = repository.get(identifier, self.context.device_id)
        self.assertEqual(before.state, OutboxState.SENDING)
        await self.invalid_frames(30)
        await self.until(lambda: self.owner.view.status == LifecycleStatus.OVERLOADED)
        await self.start()
        after = repository.get(identifier, self.context.device_id)
        self.assertEqual((after.state, after.frame_json, after.attempt_count),
                         (OutboxState.UNKNOWN, before.frame_json, before.attempt_count))
        self.assertEqual(self.wires[-1].sent, [])

    async def test_summary_validation_and_rejection_limit_validation(self):
        for counts in ([], (), (("private-category", 1),), ((DiagnosticKind.ECHO, True),),
                       ((DiagnosticKind.ECHO, 0),), ((DiagnosticKind.ECHO, MAX_DIAGNOSTIC_COUNT + 1),),
                       ((DiagnosticKind.ECHO, 1), (DiagnosticKind.ECHO, 2))):
            with self.subTest(counts=counts), self.assertRaises(ApplicationContractError) as caught:
                DiagnosticSummary(self.context, counts)
            self.assertNotIn("private-category", str(caught.exception))
        for limit in (True, 0, -1, 4097, 1.0, "256", None):
            with self.subTest(limit=limit), self.assertRaises(ApplicationContractError):
                MessagingLifecycle(self.auth, self.database, DirectoryService(self.auth, self.database), rejection_limit=limit)


if __name__ == "__main__":
    unittest.main()
