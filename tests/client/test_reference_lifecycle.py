"""Real adapter/frame parsing routes only this runtime's attempted references."""

import asyncio
import json
import unittest
from uuid import uuid4

from client.application.events import FrameReceived
from client.application.lifecycle import LifecycleStatus
from client.application.messaging_events import RemoteNotice
from client.application.outbox_events import OutboxNotice
from client.storage.outbox import OutboxRepository
from tests.client.test_lifecycle import LifecycleFixture
from tests.client.test_messages import BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE


def error_frame(row, *, reference=True, code="server_error"):
    value = {"v": 1, "type": "error", "code": code, "detail": "untrusted remote detail"}
    if reference:
        value["ref"] = {"recipient_device_id": row.recipient_device_id,
                        "session_id": row.session_id, "sequence": row.sequence}
    return value


class ReferenceLifecycleTests(LifecycleFixture, unittest.IsolatedAsyncioTestCase):
    async def attempted(self):
        sid = await self.establish()
        self.owner._run.outbox._timeout = 30
        local_id = str(uuid4())
        await self.owner.send(local_id=local_id, session_id=sid, peer_user_id=BOB,
                              peer_device_id=PEER_DEVICE, plaintext=b"reference routing")
        self.owner.drain_events()
        self.collected.clear()
        self.repository = OutboxRepository(self.database, self.context.scope)
        return self.repository.get(local_id, DEVICE)

    async def inject(self, value):
        await self.wires[-1].queue.put(FrameReceived(self.context, json.dumps(value)))

    async def sentinel(self):
        await self.inject({"v": 1, "type": "error", "code": "sentinel", "detail": "not displayed"})
        await self.harness.until(lambda: any(isinstance(event, RemoteNotice) and event.code == "sentinel"
                                             for event in self.collect()))

    async def test_real_parser_correlates_once_without_closing_session_or_changing_outbox(self):
        row = await self.attempted()
        runtime = self.owner.view.runtime_id
        for _ in range(100):
            await self.inject(error_frame(row, code="device_revoked"))
        await self.sentinel()
        notices = [event for event in self.collected if isinstance(event, OutboxNotice)]
        self.assertEqual(len(notices), 1)
        self.assertEqual((notices[0].local_id, notices[0].code), (row.local_id, "device_revoked"))
        self.assertEqual(self.repository.get(row.local_id, DEVICE), row)
        self.assertEqual(self.owner.view.runtime_id, runtime)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        self.assertEqual(self.security.adapters[-1].get_session_info(row.session_id).state.value, "active")
        self.assertEqual(self.owner._run.rejected, 0)

    async def test_unmatched_and_invalid_ref_do_not_assign_or_settle_an_item(self):
        row = await self.attempted()
        unmatched = error_frame(row)
        unmatched["ref"]["session_id"] = str(uuid4())
        await self.inject(unmatched)
        invalid = error_frame(row)
        invalid["ref"]["sequence"] = True
        await self.inject(invalid)
        await self.sentinel()
        self.assertFalse(any(isinstance(event, OutboxNotice) for event in self.collected))
        self.assertEqual(self.repository.get(row.local_id, DEVICE), row)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)

    async def test_legacy_error_without_ref_remains_a_generic_notice(self):
        row = await self.attempted()
        await self.inject(error_frame(row, reference=False))
        await self.harness.until(lambda: any(isinstance(event, RemoteNotice) for event in self.collect()))
        self.assertFalse(any(isinstance(event, OutboxNotice) for event in self.collected))
        self.assertEqual(self.repository.get(row.local_id, DEVICE), row)

    async def test_reference_from_old_connection_does_not_match_after_reconnect(self):
        row = await self.attempted()
        previous = self.owner._run
        await self.owner.stop()
        await self.start()
        self.owner.drain_events()
        self.collected.clear()
        previous.publish(RemoteNotice(self.context, "error", None, None, "device_revoked"))
        await self.inject(error_frame(row))
        await self.sentinel()
        self.assertFalse(any(isinstance(event, OutboxNotice) for event in self.collected))
        current = self.repository.get(row.local_id, DEVICE)
        self.assertEqual((current.frame_json, current.attempt_count), (row.frame_json, 1))
        self.assertNotEqual(self.owner.view.runtime_id, previous.runtime_id)
