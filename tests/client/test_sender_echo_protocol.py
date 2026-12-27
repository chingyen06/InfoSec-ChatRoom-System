import asyncio
import json
import unittest
from unittest.mock import patch

from client.application.echo_events import EchoOutcome
from client.application.events import FrameReceived
from client.application.messaging_events import PlaintextReceived, RemoteNotice
from client.domain.echo import EchoStatus
from client.storage.outbox import OutboxState
from tests.client import test_outbox_protocol as fixtures
from tests.client.test_messages import ALICE
from tests.client.test_messaging_bridge import Sink
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE
from tests.client.test_sender_echo import echo


class RealSenderEchoProtocolTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.driver = fixtures.RealOutboxProtocolTests()
        await self.driver.asyncSetUp()
        self.sink = Sink()
        self.driver.service._echo_sink = self.sink

    async def asyncTearDown(self):
        await self.driver.asyncTearDown()

    async def wait_stored(self):
        await self.driver.harness.until(lambda: (
            self.driver.repository.get(self.driver.local_id, DEVICE).state == OutboxState.STORED
            and any(isinstance(event, EchoOutcome) and event.status in (EchoStatus.CONFIRMED, EchoStatus.DUPLICATE)
                    for event in self.sink.events)
        ))

    async def test_real_echo_is_consumed_before_adapter_and_closes_no_crypto_session(self):
        await self.driver.send()
        row = self.driver.repository.get(self.driver.local_id, DEVICE)
        frame = FrameReceived(self.driver.context, echo(row.prepared_for(self.driver.context)))
        adapter = self.driver.harness.security[0].adapters[0]
        before = adapter.get_session_info(self.driver.sid)
        with patch.object(adapter, "receive_frame", side_effect=AssertionError("Echo entered crypto")):
            await self.driver.harness.wires[0].queue.put(frame)
            await self.wait_stored()
        self.assertEqual(adapter.get_session_info(self.driver.sid), before)
        self.assertEqual(self.sink.events[-1].status, EchoStatus.CONFIRMED)

    async def test_echo_after_old_session_closed_needs_no_session_key_or_adapter_lookup(self):
        await self.driver.send()
        row = self.driver.repository.get(self.driver.local_id, DEVICE)
        adapter = self.driver.harness.security[0].adapters[0]
        adapter.close_session(self.driver.sid)
        with patch.object(adapter, "receive_frame", side_effect=AssertionError("old Echo entered crypto")):
            await self.driver.harness.wires[0].queue.put(FrameReceived(self.driver.context, echo(row.prepared_for(self.driver.context))))
            await self.wait_stored()
        self.assertEqual(adapter.get_session_info(self.driver.sid).state.value, "closed")

    async def test_other_device_echo_is_dropped_but_ack_still_reaches_normal_notice_path(self):
        await self.driver.send()
        row = self.driver.repository.get(self.driver.local_id, DEVICE)
        adapter = self.driver.harness.security[0].adapters[0]
        received = []
        original = adapter.receive_frame

        def record(raw):
            received.append(json.loads(raw)["type"])
            return original(raw)

        raw = echo(row.prepared_for(self.driver.context), sender_device_id=PEER_DEVICE)
        ack = json.dumps({"v": 1, "type": "key_exchange_ack", "data": {"session_id": self.driver.sid, "payload_type": "confirmation"}})
        with patch.object(adapter, "receive_frame", record):
            await self.driver.harness.wires[0].queue.put(FrameReceived(self.driver.context, raw))
            await self.driver.harness.wires[0].queue.put(FrameReceived(self.driver.context, ack))
            await self.driver.harness.until(lambda: any(isinstance(event, RemoteNotice) for event in self.driver.harness.sinks[0].events))
        self.assertEqual(received, ["key_exchange_ack"])
        self.assertEqual(self.driver.repository.get(self.driver.local_id, DEVICE).state, OutboxState.SENDING)
        self.assertEqual(self.sink.events, [])

    async def test_echo_queued_before_socket_return_does_not_deadlock_outbox_and_handshake_locks(self):
        wire = self.driver.harness.wires[0]
        original = wire.send_frame

        async def early_echo(raw):
            await original(raw)
            row = self.driver.repository.get(self.driver.local_id, DEVICE)
            await wire.queue.put(FrameReceived(self.driver.context, echo(row.prepared_for(self.driver.context))))
            await asyncio.sleep(.01)

        with patch.object(wire, "send_frame", early_echo):
            await asyncio.wait_for(self.driver.send(), 1)
            await self.wait_stored()
        self.assertTrue(any(isinstance(event, EchoOutcome) for event in self.sink.events))

    async def test_local_incoming_frame_still_gets_real_crypto_verification_and_plaintext_delivery(self):
        await self.driver.send()
        peer = self.driver.harness.b
        prepared = await peer.prepare_message(session_id=self.driver.sid, peer_user_id=ALICE,
                                              peer_device_id=DEVICE, plaintext=b"verified incoming reply")
        await peer.send_prepared(prepared)
        await self.driver.harness.until(lambda: any(isinstance(event, PlaintextReceived) for event in self.driver.harness.sinks[0].events))
        incoming = next(event for event in self.driver.harness.sinks[0].events if isinstance(event, PlaintextReceived))
        self.assertEqual(incoming.plaintext, b"verified incoming reply")
        self.assertEqual(self.driver.repository.get(self.driver.local_id, DEVICE).state, OutboxState.SENDING)
