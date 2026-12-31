"""Local A/B/C delivery isolation; no inferred Server revocation or new protocol."""

import json
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace

from client.application.events import FrameReceived
from client.application.outbox import OutboxService, SendStatus
from client.domain.echo import EchoStatus
from client.storage.database import LocalDatabase
from client.storage.outbox import OutboxRepository, OutboxState, OutboxStorageError
from client.storage.revocations import DeliveryBlocked, RevocationRepository
from tests.client import test_outbox as fixtures
from tests.client import test_outbox_send as send_fixtures
from tests.client.test_messages import BOB, CAROL
from tests.client.test_schema_v2 import DEVICE, OTHER_SESSION, PEER_DEVICE, SESSION
from tests.client.test_sender_echo import echo

CAROL_DEVICE = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"


class OutboxIsolationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.harness = send_fixtures.OutboxSendTests()
        await self.harness.asyncSetUp()
        self.harness.service._timeout = 60
        self.repository = self.harness.repository
        self.context = self.harness.context

    async def asyncTearDown(self):
        await self.harness.asyncTearDown()

    async def send_other(self, *, service=None, user=CAROL, device=CAROL_DEVICE, session=OTHER_SESSION):
        identifier = str(uuid.uuid4())
        result = await (service or self.harness.service).send(
            local_id=identifier, session_id=session, peer_user_id=user, peer_device_id=device,
            plaintext=b"independent synthetic message")
        return identifier, result

    def enqueue(self, *, user=BOB, device=PEER_DEVICE, session=SESSION, sequence=1):
        identifier = str(uuid.uuid4())
        frame = fixtures.prepared(self.context, peer=user, recipient=device, session=session, sequence=sequence)
        self.repository.enqueue(identifier, frame)
        return identifier

    async def test_sending_to_b_does_not_block_c_or_settle_b(self):
        await self.harness.send()
        before = self.repository.get(self.harness.local_id, DEVICE)
        identifier, result = await self.send_other()
        self.assertEqual((result.status, result.attempt_count), (SendStatus.AWAITING_CONFIRMATION, 1))
        self.assertEqual(self.repository.get(identifier, DEVICE).state, OutboxState.SENDING)
        self.assertEqual(self.repository.get(self.harness.local_id, DEVICE), before)
        self.assertEqual(len(self.harness.messenger.sent), 2)

    async def test_unknown_b_does_not_block_c_or_exact_ciphertext_retry(self):
        self.harness.messenger.fail_write = True
        result = await self.harness.send()
        self.assertEqual(result.status, SendStatus.RESULT_UNKNOWN)
        before = self.repository.get(self.harness.local_id, DEVICE)
        self.harness.messenger.fail_write = False
        identifier, result = await self.send_other()
        self.assertEqual(result.status, SendStatus.AWAITING_CONFIRMATION)
        retried = await self.harness.service.retry(self.harness.local_id)
        self.assertEqual((retried.status, retried.attempt_count), (SendStatus.AWAITING_CONFIRMATION, 2))
        self.assertEqual(self.harness.messenger.encryptions, 2)
        self.assertEqual(self.harness.messenger.replayed[0].raw_frame, before.frame_json)
        self.assertEqual(self.repository.get(identifier, DEVICE).state, OutboxState.SENDING)

    async def test_b_confirmation_timeout_does_not_require_reconnect_to_send_c(self):
        self.harness.service._timeout = .04
        await self.harness.send()
        await self.harness.until(lambda: self.repository.get(self.harness.local_id, DEVICE).state == OutboxState.UNKNOWN)
        self.harness.service._timeout = 60
        _, result = await self.send_other()
        self.assertEqual(result.status, SendStatus.AWAITING_CONFIRMATION)
        row = self.repository.get(self.harness.local_id, DEVICE)
        self.assertEqual((row.state, row.last_error_code), (OutboxState.UNKNOWN, "confirmation_timeout"))
        self.assertEqual(self.harness.messenger.replayed, [])

    async def test_same_account_other_device_and_fresh_session_are_independent(self):
        await self.harness.send()
        self.repository.mark_unknown(self.harness.local_id, DEVICE, 1)
        for device in (CAROL_DEVICE, PEER_DEVICE):
            with self.subTest(device=device):
                _, result = await self.send_other(user=BOB, device=device)
                self.assertEqual(result.status, SendStatus.AWAITING_CONFIRMATION)
        self.assertEqual(self.repository.get(self.harness.local_id, DEVICE).state, OutboxState.UNKNOWN)

    async def test_late_b_echo_unblocks_its_session_while_c_is_unconfirmed(self):
        await self.harness.send()
        blocked = str(uuid.uuid4())
        result = await self.harness.send(blocked)
        self.assertEqual(result.status, SendStatus.QUEUE_BLOCKED)
        original = self.repository.get(blocked, DEVICE)
        _, result = await self.send_other()
        self.assertEqual(result.status, SendStatus.AWAITING_CONFIRMATION)
        self.repository.mark_unknown(self.harness.local_id, DEVICE, 1)
        receipt = await self.harness.service.accept_echo(FrameReceived(
            self.context, echo(self.harness.messenger.prepared[0])))
        self.assertEqual(receipt.status, EchoStatus.CONFIRMED)
        result = await self.harness.service.retry(blocked)
        self.assertEqual((result.status, result.attempt_count), (SendStatus.AWAITING_CONFIRMATION, 1))
        self.assertEqual(self.harness.messenger.encryptions, 3)
        self.assertEqual(self.harness.messenger.replayed[0].raw_frame, original.frame_json)

    async def test_out_of_order_and_duplicate_echoes_only_confirm_the_exact_item(self):
        await self.harness.send()
        identifier, _ = await self.send_other()
        self.repository.mark_unknown(self.harness.local_id, DEVICE, 1)
        raw_c = echo(self.harness.messenger.prepared[1])
        first = await self.harness.service.accept_echo(FrameReceived(self.context, raw_c))
        self.assertEqual((first.status, first.local_id), (EchoStatus.CONFIRMED, identifier))
        self.assertEqual(self.repository.get(self.harness.local_id, DEVICE).state, OutboxState.UNKNOWN)
        raw_b = echo(self.harness.messenger.prepared[0])
        late = await self.harness.service.accept_echo(FrameReceived(self.context, raw_b))
        self.assertEqual((late.status, late.local_id), (EchoStatus.CONFIRMED, self.harness.local_id))
        before = self.repository.get(self.harness.local_id, DEVICE)
        duplicate = await self.harness.service.accept_echo(FrameReceived(self.context, raw_c))
        self.assertEqual(duplicate.status, EchoStatus.DUPLICATE)
        self.assertEqual(self.repository.get(self.harness.local_id, DEVICE), before)
        self.assertEqual(self.harness.messenger.encryptions, 2)

    async def test_uncorrelated_revoked_notice_cannot_settle_or_revoke_either_item(self):
        await self.harness.send()
        identifier, _ = await self.send_other()
        before = tuple(self.repository.get(item, DEVICE) for item in (self.harness.local_id, identifier))
        raw = json.dumps({"v": 1, "type": "error", "code": "device_revoked", "detail": "device revoked"})
        self.assertFalse(await self.harness.service.route_frame(FrameReceived(self.context, raw)))
        self.assertEqual(tuple(self.repository.get(item, DEVICE) for item in (self.harness.local_id, identifier)), before)

    async def test_durable_peer_block_stops_b_new_sends_and_retries_without_blocking_c(self):
        await self.harness.send()
        self.repository.mark_unknown(self.harness.local_id, DEVICE, 1)
        original = self.repository.get(self.harness.local_id, DEVICE)
        RevocationRepository(self.harness.database, self.context.scope).peer("alice", DEVICE, BOB, PEER_DEVICE)
        with self.assertRaises(DeliveryBlocked):
            await self.harness.service.retry(self.harness.local_id)
        with self.assertRaises(DeliveryBlocked):
            await self.harness.send(str(uuid.uuid4()))
        _, result = await self.send_other()
        self.assertEqual(result.status, SendStatus.AWAITING_CONFIRMATION)
        self.assertEqual(self.repository.get(self.harness.local_id, DEVICE), original)
        self.assertEqual(self.harness.messenger.replayed, [])
        self.assertEqual([frame.peer_user_id for frame in self.harness.messenger.sent], [BOB, CAROL])

    async def test_restart_preserves_b_unknown_and_allows_c_then_exact_b_retry(self):
        await self.harness.send()
        before = self.repository.get(self.harness.local_id, DEVICE)
        await self.harness.service.close()
        context = replace(self.context, login_id=str(uuid.uuid4()))
        repository = OutboxRepository(LocalDatabase(self.harness.database.path), context.scope)
        messenger = send_fixtures.FakeMessenger(context, repository)
        service = OutboxService(context, repository, messenger, is_current=lambda origin: origin == context,
                                confirmation_timeout=60)
        self.addAsyncCleanup(service.close)
        self.assertEqual(await service.recover_interrupted(), 1)
        _, result = await self.send_other(service=service)
        self.assertEqual(result.status, SendStatus.AWAITING_CONFIRMATION)
        self.assertEqual(repository.get(self.harness.local_id, DEVICE).state, OutboxState.UNKNOWN)
        await service.retry(self.harness.local_id)
        self.assertEqual(messenger.encryptions, 1)
        self.assertEqual(messenger.replayed[0].raw_frame, before.frame_json)
        self.assertEqual(messenger.replayed[0].context, context)

    async def test_concurrent_claims_keep_one_attempt_per_session_and_allow_other_peer(self):
        identifiers = (self.enqueue(), self.enqueue(sequence=2),
                       self.enqueue(user=CAROL, device=CAROL_DEVICE, session=OTHER_SESSION))
        gate = threading.Barrier(3)

        def claim(identifier):
            gate.wait(5)
            return OutboxRepository(LocalDatabase(self.harness.database.path), self.context.scope).claim(identifier, DEVICE)

        with ThreadPoolExecutor(max_workers=3) as executor:
            results = list(executor.map(claim, identifiers))
        self.assertEqual(sum(item is not None for item in results[:2]), 1)
        self.assertIsNotNone(results[2])
        self.assertEqual(self.repository.get(identifiers[2], DEVICE).attempt_count, 1)

    async def test_revoked_local_device_still_prevents_claims_for_every_peer(self):
        identifiers = (self.enqueue(), self.enqueue(user=CAROL, device=CAROL_DEVICE, session=OTHER_SESSION))
        with closing(self.harness.database.connect()) as connection, connection:
            connection.execute("UPDATE local_devices SET status='revoked' WHERE device_id=?", (DEVICE,))
        for identifier in identifiers:
            with self.subTest(identifier=identifier), self.assertRaises(OutboxStorageError):
                self.repository.claim(identifier, DEVICE)
            self.assertEqual(self.repository.get(identifier, DEVICE).attempt_count, 0)


if __name__ == "__main__":
    unittest.main()
