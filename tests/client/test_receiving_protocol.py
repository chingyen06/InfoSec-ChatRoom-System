"""Real live-decrypt/replay commits with ciphertext-first P2 receiving."""

import base64
import json
import unittest
import uuid
from unittest.mock import patch

from client.application.events import FrameReceived
from client.application.messaging_events import PlaintextReceived
from client.application.outbox import OutboxService
from client.application.receive_events import ReceiveOutcome
from client.application.receiving import ReceiveService
from client.domain.receiving import PROCESSING, ReceiveStatus
from client.storage.database import LocalDatabase
from client.storage.migrations import LocalDatabaseError
from client.storage.outbox import OutboxRepository, OutboxState
from client.storage.receiving import ReceiveRepository
from tests.client import test_handshakes as handshake_fixtures
from tests.client import test_outbox as outbox_fixtures
from tests.client.test_messages import ALICE, BOB
from tests.client.test_messaging_bridge import Sink
from tests.client.test_messaging_bridge_protocol import relay
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE
from tests.client.test_sender_echo import echo

SECRET = b"verified receive plaintext with real replay commit"


class RealReceiveProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.harness = handshake_fixtures.HandshakeServiceTests()
        await self.harness.asyncSetUp()
        self.sid = await self.harness.established()
        self.context = self.harness.a.context
        self.database = LocalDatabase(self.harness.temporary.name + "/receiver.sqlite3")
        outbox_fixtures.seed(self.database, self.context)
        self.repository = ReceiveRepository(self.database, self.context.scope)
        self.sink = Sink()
        self.service = ReceiveService(self.context, self.repository, self.harness.a, is_current=self.harness.auths[0].accepts,
                                       event_sink=self.sink)
        self.adapter = self.harness.security[0].adapters[0]
        self.original_receive = self.adapter.receive_frame
        self.crypto_calls = []
        self.spy = patch.object(self.adapter, "receive_frame", self.record_receive)
        self.spy.start()

    def record_receive(self, raw):
        self.crypto_calls.append(raw)
        # The durable attempt journal must precede the actual replay commit.
        message_id = json.loads(raw)["data"]["id"]
        record = self.repository.get(DEVICE, message_id)
        self.assertEqual((record.verification_state, record.last_error_code), ("pending", PROCESSING))
        return self.original_receive(raw)

    async def asyncTearDown(self):
        self.spy.stop()
        await self.service.close()
        await self.harness.asyncTearDown()

    async def send(self):
        prepared = await self.harness.b.prepare_message(session_id=self.sid, peer_user_id=ALICE,
                                                        peer_device_id=DEVICE, plaintext=SECRET)
        await self.harness.b.send_prepared(prepared)
        return prepared

    def outcomes(self, status):
        return [event for event in self.sink.events if isinstance(event, ReceiveOutcome) and event.status == status]

    def plaintext(self):
        return [event for event in self.sink.events if isinstance(event, PlaintextReceived)]

    async def wait_for(self, status):
        await self.harness.until(lambda: self.outcomes(status))
        return self.outcomes(status)[-1]

    async def test_real_replay_commit_and_verified_state_precede_memory_delivery(self):
        await self.send()
        outcome = await self.wait_for(ReceiveStatus.DELIVERED)
        record = self.repository.get(DEVICE, outcome.message_id)
        self.assertEqual((record.verification_state, record.decryption_state, record.is_read), ("verified", "decrypted", False))
        self.assertEqual(self.adapter.get_session_info(self.sid).highest_received_sequence, 1)
        self.assertEqual(self.plaintext()[0].plaintext, SECRET)
        self.assertFalse(any(isinstance(event, PlaintextReceived) for event in self.harness.sinks[0].events))
        self.assertNotIn(SECRET, self.database.path.read_bytes())
        self.assertEqual(len(self.crypto_calls), 1)

    async def test_db_failure_after_real_replay_commit_retries_only_receipt_state(self):
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            await self.send()
            outcome = await self.wait_for(ReceiveStatus.STATE_SAVE_FAILED)
        self.assertEqual(self.adapter.get_session_info(self.sid).highest_received_sequence, 1)
        self.assertEqual(self.repository.get(DEVICE, outcome.message_id).verification_state, "pending")
        self.assertEqual(self.plaintext(), [])
        self.assertFalse(any(isinstance(event, PlaintextReceived) for event in self.harness.sinks[0].events))
        self.assertEqual((await self.service.retry_state(outcome.message_id)).status, ReceiveStatus.DELIVERED)
        self.assertEqual(self.plaintext()[0].plaintext, SECRET)
        self.assertEqual(len(self.crypto_calls), 1)
        self.assertEqual(self.adapter.get_session_info(self.sid).highest_received_sequence, 1)
        raw = '{"v":1,"type":"message","data":' + self.repository.get(DEVICE, outcome.message_id).envelope.raw_json + '}'
        await self.harness.wires[0].queue.put(FrameReceived(self.context, raw))
        await self.wait_for(ReceiveStatus.DUPLICATE)
        self.assertEqual(len(self.crypto_calls), 1)
        self.assertEqual(len(self.plaintext()), 1)

    async def test_pending_db_failure_never_calls_real_decrypt_and_can_resume_ciphertext(self):
        with patch.object(ReceiveRepository, "stage", side_effect=LocalDatabaseError("fixture")):
            await self.send()
            outcome = await self.wait_for(ReceiveStatus.PENDING_SAVE_FAILED)
        self.assertEqual(self.crypto_calls, [])
        self.assertIsNone(self.repository.get(DEVICE, outcome.message_id))
        self.assertEqual((await self.service.retry_pending(outcome.message_id)).status, ReceiveStatus.DELIVERED)
        self.assertEqual(len(self.crypto_calls), 1)

    async def test_missing_session_is_explicit_and_does_not_create_fake_decryption_state(self):
        self.adapter.close_session(self.sid)
        await self.send()
        outcome = await self.wait_for(ReceiveStatus.MISSING_KEYS)
        record = self.repository.get(DEVICE, outcome.message_id)
        self.assertEqual((record.verification_state, record.decryption_state), ("missing_key", "missing_key"))
        self.assertEqual(self.plaintext(), [])
        self.assertEqual((await self.service.retry_pending(outcome.message_id)).status, ReceiveStatus.MISSING_KEYS)
        self.assertEqual(len(self.crypto_calls), 1)

    async def test_authentication_rejection_does_not_consume_valid_packet_replay_slot(self):
        prepared = await self.harness.b.prepare_message(session_id=self.sid, peer_user_id=ALICE, peer_device_id=DEVICE, plaintext=SECRET)
        raw = relay(self.harness.b.context, prepared.raw_frame)
        changed = json.loads(raw)
        ciphertext = bytearray(base64.b64decode(changed["data"]["ciphertext"]))
        ciphertext[0] ^= 1
        changed["data"]["ciphertext"] = base64.b64encode(ciphertext).decode()
        await self.harness.wires[0].queue.put(FrameReceived(self.context, json.dumps(changed)))
        rejected = await self.wait_for(ReceiveStatus.REJECTED)
        self.assertEqual(self.repository.get(DEVICE, rejected.message_id).verification_state, "rejected")
        self.assertEqual(self.adapter.get_session_info(self.sid).highest_received_sequence, 0)
        self.assertEqual(self.plaintext(), [])
        valid = relay(self.harness.b.context, prepared.raw_frame)  # independent unsigned server ID
        await self.harness.wires[0].queue.put(FrameReceived(self.context, valid))
        await self.wait_for(ReceiveStatus.DELIVERED)
        self.assertEqual(self.adapter.get_session_info(self.sid).highest_received_sequence, 1)
        self.assertEqual(self.plaintext()[0].plaintext, SECRET)

    async def test_changed_unsigned_server_id_cannot_deliver_same_authenticated_packet_twice(self):
        prepared = await self.send()
        first = await self.wait_for(ReceiveStatus.DELIVERED)
        await self.harness.wires[0].queue.put(FrameReceived(self.context, relay(self.harness.b.context, prepared.raw_frame)))
        second = await self.wait_for(ReceiveStatus.REPLAY_REJECTED)
        self.assertNotEqual(first.message_id, second.message_id)
        self.assertEqual(self.repository.get(DEVICE, first.message_id).verification_state, "verified")
        self.assertEqual(self.repository.get(DEVICE, second.message_id).last_error_code, "receive_replay_rejected")
        self.assertEqual(len(self.plaintext()), 1)
        self.assertEqual(self.adapter.get_session_info(self.sid).highest_received_sequence, 1)

    async def test_outbox_echo_routing_and_ciphertext_first_incoming_processing_coexist(self):
        repository = OutboxRepository(self.database, self.context.scope)
        echo_sink = Sink()
        outbox = OutboxService(self.context, repository, self.harness.a, is_current=self.harness.auths[0].accepts, event_sink=echo_sink)
        local_id = str(uuid.uuid4())
        try:
            await outbox.send(local_id=local_id, session_id=self.sid, peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"outgoing")
            record = repository.get(local_id, DEVICE)
            await self.harness.wires[0].queue.put(FrameReceived(self.context, echo(record.prepared_for(self.context))))
            await self.harness.until(lambda: echo_sink.events)
            self.assertEqual(repository.get(local_id, DEVICE).state, OutboxState.STORED)
            self.assertEqual(self.crypto_calls, [])
            await self.send()
            await self.wait_for(ReceiveStatus.DELIVERED)
            self.assertEqual(len(self.crypto_calls), 1)
            self.assertEqual(self.plaintext()[0].plaintext, SECRET)
        finally:
            await outbox.close()
