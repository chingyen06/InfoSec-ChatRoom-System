"""One peer's invalid input must not stop everybody's connection."""

import asyncio
import base64
import json
import os
import unittest
import uuid
from contextlib import closing

from client.application.directory import DirectoryService
from client.application.events import FrameReceived
from client.application.frame_senders import STRANGERS, current_sender, frame_sender
from client.application.lifecycle import LifecycleStatus, MessagingLifecycle
from client.application.receive_events import ReceiveOutcome
from client.domain.receiving import ReceiveStatus
from tests.client.test_lifecycle import SECRET, LifecycleFixture
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE


def random_b64(size):
    return base64.b64encode(os.urandom(size)).decode()


def stranger():
    return str(uuid.uuid4()), str(uuid.uuid4())


def invalid_message(sender):
    return json.dumps({"v": 1, "type": "message", "data": {
        "id": str(uuid.uuid4()), "type": "message", "version": 2, "session_id": str(uuid.uuid4()),
        "sender_id": sender[0], "sender_device_id": sender[1], "recipient_id": ALICE, "recipient_device_id": DEVICE,
        "ciphertext": random_b64(32), "nonce": random_b64(12), "sequence": 1, "signature": random_b64(64),
        "created_at": "2026-12-16T00:00:00Z"}})


def invalid_handshake(sender):
    return json.dumps({"v": 1, "type": "key_exchange", "data": {
        "sender_id": sender[0], "sender_device_id": sender[1], "recipient_id": ALICE, "recipient_device_id": DEVICE,
        "payload": {"version": 2, "type": "init", "session_id": str(uuid.uuid4()),
                    "initiator_user_id": sender[0], "initiator_device_id": sender[1],
                    "responder_user_id": ALICE, "responder_device_id": DEVICE,
                    "ephemeral_public_key": random_b64(32), "init_hash": None, "signature": random_b64(64)}}})


class SenderRejectionTests(LifecycleFixture, unittest.IsolatedAsyncioTestCase):
    async def limit(self, value):
        await self.owner.close()
        self.owner = MessagingLifecycle(self.auth, self.database, DirectoryService(self.auth, self.database),
            identity_provider=self.identity, security_provider=self.security, transport_factory=self.make_wire,
            rejection_limit=value)

    async def until(self, predicate):
        async with asyncio.timeout(60):  # Hundreds of rows are written to a real database file.
            while not predicate():
                await asyncio.sleep(.001)

    async def flood(self, frames):
        for raw in frames:
            await self.wires[-1].queue.put(FrameReceived(self.context, raw))
        await self.until(self.wires[-1].queue.empty)

    def rows(self):
        with closing(self.database.connect()) as db:
            return db.execute("SELECT COUNT(*) FROM envelopes").fetchone()[0]

    async def assert_chat_still_works(self, sid):
        frame = await self.harness.b.prepare_message(session_id=sid, peer_user_id=ALICE, peer_device_id=DEVICE,
                                                     plaintext=SECRET)
        await self.harness.b.send_prepared(frame)
        delivered = []

        def arrived():
            delivered.extend(event.message_id for event in self.collect()
                             if isinstance(event, ReceiveOutcome) and event.status == ReceiveStatus.DELIVERED)
            self.collected.clear()
            return delivered

        await self.until(arrived)
        message_id, = delivered
        self.assertEqual((await self.owner.local_content(message_id)).value.plaintext, SECRET)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)

    async def test_stranger_messages_never_stop_the_connection_or_a_trusted_chat(self):
        await self.limit(16)
        sid = await self.establish()
        run, before, mallory = self.owner._run, self.rows(), stranger()
        await self.flood(invalid_message(mallory) for _ in range(300))
        await self.assert_chat_still_works(sid)
        self.assertIs(self.owner._run, run)
        self.assertEqual((run.rejected, run.sender_rejections), (0, {STRANGERS: 16}))
        self.assertEqual(self.rows(), before + 16 + 1)  # The budget also bounds what strangers can store.

    async def test_stranger_handshakes_never_stop_the_connection_or_a_trusted_chat(self):
        await self.limit(16)
        sid = await self.establish()
        run, mallory = self.owner._run, stranger()
        await self.flood(invalid_handshake(mallory) for _ in range(300))
        await self.assert_chat_still_works(sid)
        self.assertEqual((run.rejected, run.sender_rejections), (0, {STRANGERS: 16}))

    async def test_new_accounts_do_not_give_strangers_a_new_budget(self):
        await self.limit(16)
        sid = await self.establish()
        run = self.owner._run
        await self.flood(build(stranger()) for _ in range(50) for build in (invalid_message, invalid_handshake))
        await self.assert_chat_still_works(sid)
        self.assertEqual((run.rejected, run.sender_rejections), (0, {STRANGERS: 16}))

    async def test_strangers_do_not_fill_the_event_queue_while_the_ui_is_paused(self):
        await self.start()
        self.owner.drain_events()
        run = self.owner._run
        await self.flood(invalid_message(stranger()) for _ in range(300))
        await self.until(lambda: run.sender_rejections == {STRANGERS: 256})
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        self.assertEqual(len(run.events), 1)

    async def test_trusted_device_uses_its_own_budget_and_only_it_is_ignored(self):
        await self.limit(8)
        sid = await self.establish()
        run = self.owner._run
        await self.flood(invalid_message(stranger()) for _ in range(20))
        await self.assert_chat_still_works(sid)
        await self.flood(invalid_message((BOB, PEER_DEVICE)) for _ in range(20))
        await self.until(lambda: run.sender_rejections == {STRANGERS: 8, (BOB, PEER_DEVICE): 8})
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        # Confirming the contact again is enough to talk again; no reconnect needed.
        self.collected.clear()
        await self.assert_chat_still_works(await self.establish())
        self.assertIs(self.owner._run, run)

    async def test_own_storage_faults_keep_the_connection_budget(self):
        await self.limit(3)
        await self.start()
        run = self.owner._run
        for sender, expected in (((BOB, PEER_DEVICE), (1, {})), (STRANGERS, (1, {STRANGERS: 1}))):
            token = current_sender.set(sender)
            try:
                run.publish(ReceiveOutcome(self.context, ReceiveStatus.STATE_SAVE_FAILED, str(uuid.uuid4())))
            finally:
                current_sender.reset(token)
            self.assertEqual((run.rejected, run.sender_rejections), expected)

    async def test_reconnect_gives_every_sender_a_fresh_budget(self):
        await self.limit(8)
        await self.start()
        await self.flood(invalid_message(stranger()) for _ in range(20))
        await self.owner.stop()
        sid = await self.establish()
        self.assertEqual(self.owner._run.sender_rejections, {})
        await self.assert_chat_still_works(sid)

    async def test_frame_sender(self):
        mallory = stranger()
        self.assertEqual(frame_sender(self.context, invalid_message(mallory)), mallory)
        self.assertEqual(frame_sender(self.context, invalid_handshake(mallory)), mallory)
        own = json.dumps({"type": "message", "data": {"sender_id": ALICE, "sender_device_id": DEVICE}})
        for raw in (own, "{", "[]", "[" * 2000, '{"type":"error","data":{}}'):
            self.assertIsNone(frame_sender(self.context, raw))
        for raw in ('{"type":"message","data":null}', '{"type":"message","data":{"sender_id":[]}}'):
            self.assertEqual(frame_sender(self.context, raw), ("", ""))


if __name__ == "__main__":
    unittest.main()
