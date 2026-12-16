"""Outbox + real HandshakeService/Member 3 protocol; fixture keys stay in memory."""

import unittest
import uuid
from unittest.mock import patch

from client.application.messaging_events import PlaintextReceived
from client.application.outbox import OutboxService, SendStatus
from client.storage.database import LocalDatabase
from client.storage.migrations import LocalDatabaseError
from client.storage.outbox import OutboxRepository, OutboxState
from tests.client import test_handshakes as handshake_fixtures
from tests.client import test_outbox as outbox_fixtures
from tests.client.test_messages import BOB
from tests.client.test_schema_v2 import PEER_DEVICE


class RealOutboxProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.harness = handshake_fixtures.HandshakeServiceTests()
        await self.harness.asyncSetUp()
        self.sid = await self.harness.established()
        self.database = LocalDatabase(self.harness.temporary.name + "/outbox.sqlite3")
        self.context = self.harness.a.context
        outbox_fixtures.seed(self.database, self.context)
        self.repository = OutboxRepository(self.database, self.context.scope)
        self.service = OutboxService(self.context, self.repository, self.harness.a, is_current=self.harness.auths[0].accepts)
        self.local_id = str(uuid.uuid4())

    async def asyncTearDown(self):
        await self.service.close()
        await self.harness.asyncTearDown()

    async def send(self):
        return await self.service.send(local_id=self.local_id, session_id=self.sid, peer_user_id=BOB,
                                        peer_device_id=PEER_DEVICE, plaintext=b"real encrypted outbox message")

    async def received(self):
        await self.harness.until(lambda: any(isinstance(event, PlaintextReceived) for event in self.harness.sinks[1].events))
        return next(event for event in self.harness.sinks[1].events if isinstance(event, PlaintextReceived))

    async def test_real_encrypted_frame_is_durable_before_wire_and_receiver_decrypts_it(self):
        original_send = self.harness.wires[0].send_frame
        checked = []

        async def write(raw):
            row = self.repository.get(self.local_id, self.context.device_id)
            self.assertEqual((row.frame_json, row.state, row.attempt_count), (raw, OutboxState.SENDING, 1))
            checked.append(True)
            await original_send(raw)

        with patch.object(self.harness.wires[0], "send_frame", write):
            result = await self.send()
        self.assertEqual(result.status, SendStatus.AWAITING_CONFIRMATION)
        self.assertEqual(checked, [True])
        self.assertEqual((await self.received()).plaintext, b"real encrypted outbox message")
        self.assertNotIn(b"real encrypted outbox message", self.database.path.read_bytes())

    async def test_real_crypto_sequence_is_not_reset_or_reallocated_after_enqueue_failure(self):
        with patch.object(OutboxRepository, "enqueue", side_effect=LocalDatabaseError("fixture")):
            result = await self.send()
        self.assertEqual(result.status, SendStatus.LOCAL_SAVE_FAILED)
        adapter = self.harness.security[0].adapters[0]
        self.assertEqual(adapter.get_session_info(self.sid).sent_count, 1)
        await self.service.retry(self.local_id)
        self.assertEqual(adapter.get_session_info(self.sid).sent_count, 1)
        self.assertEqual((await self.received()).header.sequence, 1)

    async def test_unknown_old_frame_retries_after_new_handshake_without_old_local_keys(self):
        self.harness.wires[0].fail_type = "message"
        first = await self.send()
        self.assertEqual(first.status, SendStatus.RESULT_UNKNOWN)
        original = self.repository.get(self.local_id, self.context.device_id)
        adapter = self.harness.security[0].adapters[0]
        self.assertEqual(adapter.get_session_info(self.sid).state.value, "closed")
        self.harness.wires[0].fail_type = None
        progress = await self.harness.a.start_handshake("bob", PEER_DEVICE)
        new_sid = progress.session.session_id
        self.assertNotEqual(new_sid, self.sid)
        await self.harness.until(lambda: all(any(event.session.session_id == new_sid for event in self.harness.active(index))
                                            for index in (0, 1)))
        second = await self.service.retry(self.local_id)
        self.assertEqual((second.status, second.attempt_count), (SendStatus.AWAITING_CONFIRMATION, 2))
        retried = self.repository.get(self.local_id, self.context.device_id)
        self.assertEqual((retried.frame_json, retried.session_id, retried.sequence), (original.frame_json, self.sid, 1))
        self.assertEqual(adapter.get_session_info(new_sid).sent_count, 0)
        self.assertEqual(adapter.get_session_info(self.sid).state.value, "closed")
        self.assertEqual((await self.received()).header.session_id, self.sid)
