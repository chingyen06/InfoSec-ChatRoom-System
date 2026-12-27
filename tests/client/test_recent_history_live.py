import json
import unittest
from unittest.mock import patch

from client.application.directory import DirectoryService
from client.application.events import FrameReceived
from client.application.lifecycle import ContentStatus, MessagingLifecycle
from client.application.recent_history import RecentHistoryService
from client.domain.receiving import PROCESSING, ReceiveStatus
from client.storage.migrations import LocalDatabaseError
from client.storage.receiving import ReceiveRepository
from tests.client import test_receiving_protocol as fixtures
from tests.client.test_messages import ALICE, BOB
from tests.client.test_messaging_bridge_protocol import relay
from tests.client.test_schema_v2 import DEVICE


class LiveRecentHistoryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.driver = fixtures.RealReceiveProtocolTests()
        await self.driver.asyncSetUp()
        self.auth = self.driver.harness.auths[0]
        self.payload = []
        client = self.driver.harness.clients[0]
        original = client.handler
        async def handler(method, path, kwargs):
            if path == "/messages":
                return self.payload
            return await original(method, path, kwargs)
        client.handler = handler
        self.recent = RecentHistoryService(self.auth, self.driver.database)

    async def asyncTearDown(self):
        await self.recent.close()
        await self.driver.asyncTearDown()

    async def test_history_first_leaves_live_receive_eligible_for_one_real_verification(self):
        prepared = await self.driver.harness.b.prepare_message(session_id=self.driver.sid, peer_user_id=ALICE,
                                                               peer_device_id=DEVICE, plaintext=fixtures.SECRET)
        raw = relay(self.driver.harness.b.context, prepared.raw_frame)
        self.payload = [json.loads(raw)["data"]]
        result = await self.recent.refresh(BOB)
        self.assertEqual(result.value.inserted, 1)
        message_id = self.payload[0]["id"]
        record = self.driver.repository.get(DEVICE, message_id)
        self.assertEqual((record.verification_state, record.decryption_state, record.last_error_code), ("pending", "pending", None))
        self.assertEqual(self.driver.crypto_calls, [])
        await self.driver.harness.wires[0].queue.put(FrameReceived(self.driver.context, raw))
        await self.driver.wait_for(ReceiveStatus.DELIVERED)
        self.assertEqual(len(self.driver.crypto_calls), 1)
        self.assertEqual(self.driver.plaintext()[0].plaintext, fixtures.SECRET)
        self.assertEqual((await self.recent.refresh(BOB)).value.duplicates, 1)
        self.assertEqual(len(self.driver.crypto_calls), 1)

    async def test_live_first_history_merge_preserves_verification_and_never_replays_crypto(self):
        await self.driver.send()
        outcome = await self.driver.wait_for(ReceiveStatus.DELIVERED)
        record = self.driver.repository.get(DEVICE, outcome.message_id)
        self.payload = [record.envelope.to_message_out()]
        result = await self.recent.refresh(BOB)
        self.assertEqual((result.value.inserted, result.value.duplicates), (0, 1))
        record = self.driver.repository.get(DEVICE, outcome.message_id)
        self.assertEqual((record.verification_state, record.decryption_state, record.is_read), ("verified", "decrypted", False))
        self.assertEqual(len(self.driver.crypto_calls), 1)
        self.assertEqual(len(self.driver.plaintext()), 1)

    async def test_history_merge_does_not_reset_post_replay_db_failure_compensation_marker(self):
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            await self.driver.send()
            outcome = await self.driver.wait_for(ReceiveStatus.STATE_SAVE_FAILED)
        self.payload = [self.driver.repository.get(DEVICE, outcome.message_id).envelope.to_message_out()]
        self.assertEqual((await self.recent.refresh(BOB)).value.duplicates, 1)
        self.assertEqual(self.driver.repository.get(DEVICE, outcome.message_id).last_error_code, PROCESSING)
        self.assertEqual((await self.driver.service.retry_state(outcome.message_id)).status, ReceiveStatus.DELIVERED)
        self.assertEqual(len(self.driver.crypto_calls), 1)
        self.assertEqual(len(self.driver.plaintext()), 1)

    async def test_history_without_old_session_keys_is_archived_without_claiming_decryption(self):
        prepared = await self.driver.harness.b.prepare_message(session_id=self.driver.sid, peer_user_id=ALICE,
                                                               peer_device_id=DEVICE, plaintext=fixtures.SECRET)
        self.driver.adapter.close_session(self.driver.sid)
        self.payload = [json.loads(relay(self.driver.harness.b.context, prepared.raw_frame))["data"]]
        await self.recent.refresh(BOB)
        self.assertEqual(self.driver.crypto_calls, [])
        record = self.driver.repository.get(DEVICE, self.payload[0]["id"])
        self.assertEqual((record.verification_state, record.decryption_state), ("pending", "pending"))
        owner = MessagingLifecycle(self.auth, self.driver.database, DirectoryService(self.auth, self.driver.database))
        try:
            content = (await owner.local_content(self.payload[0]["id"])).value
            self.assertEqual((content.status, content.plaintext), (ContentStatus.MISSING_KEYS, None))
        finally:
            await owner.close()
