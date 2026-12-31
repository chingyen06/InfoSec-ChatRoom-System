"""Unsigned hints identify an attempted packet without settling its delivery."""

import unittest
from dataclasses import replace
from uuid import uuid4

from client.application.events import FrameReceived
from client.application.messaging_events import MessageReference, RemoteNotice
from client.application.outbox import OutboxService
from client.application.outbox_events import OutboxNotice
from client.domain.context import AccountScope
from client.storage.outbox import OutboxState
from tests.client.test_outbox import prepared
from tests.client import test_outbox_send as send_fixtures
from tests.client.test_sender_echo import echo
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE
from tests.client.test_messages import BOB


def notice_for(context, row, *, code="device_revoked", ref=None):
    return RemoteNotice(context, "error", None, None, code,
                        ref or MessageReference(row.recipient_device_id, row.session_id, row.sequence))


class OutboxReferenceTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        await send_fixtures.OutboxSendTests.asyncSetUp(self)
        self.service._timeout = 30

    asyncTearDown = send_fixtures.OutboxSendTests.asyncTearDown
    send = send_fixtures.OutboxSendTests.send
    until = send_fixtures.OutboxSendTests.until

    async def test_exact_reference_only_returns_a_hint_and_preserves_ciphertext_state_timer_and_attempt(self):
        await self.send()
        before = self.repository.get(self.local_id, DEVICE)
        timer = self.service._timers[self.local_id]
        result = self.service.match_notice(notice_for(self.context, before))
        self.assertIsInstance(result, OutboxNotice)
        self.assertEqual((result.context, result.local_id, result.peer_id, result.recipient_device_id,
                          result.session_id, result.sequence, result.attempt_count, result.code),
                         (self.context, before.local_id, before.peer_id, before.recipient_device_id,
                          before.session_id, before.sequence, 1, "device_revoked"))
        self.assertEqual(self.repository.get(self.local_id, DEVICE), before)
        self.assertIs(self.service._timers[self.local_id], timer)
        self.assertEqual((self.messenger.encryptions, len(self.messenger.sent), len(self.messenger.replayed)), (1, 1, 0))

    async def test_missing_invalid_or_unmatched_references_cannot_consume_the_real_ticket(self):
        await self.send()
        row = self.repository.get(self.local_id, DEVICE)
        valid = MessageReference(row.recipient_device_id, row.session_id, row.sequence)
        bad = (None, {}, replace(valid, recipient_device_id=str(uuid4())),
               replace(valid, recipient_device_id="invalid"), replace(valid, session_id=str(uuid4())),
               replace(valid, session_id=None), replace(valid, session_id="not-a-session"),
               replace(valid, sequence=2), replace(valid, sequence=True), replace(valid, sequence=0),
               replace(valid, sequence=2**64), replace(valid, sequence="1"))
        for reference in bad:
            with self.subTest(reference=type(reference).__name__):
                notice = RemoteNotice(self.context, "error", None, None, "server_error", reference)
                self.assertIsNone(self.service.match_notice(notice))
        self.assertIsNotNone(self.service.match_notice(notice_for(self.context, row)))
        self.assertEqual(self.repository.get(self.local_id, DEVICE), row)

    async def test_foreign_server_account_login_and_local_device_cannot_correlate(self):
        await self.send()
        row = self.repository.get(self.local_id, DEVICE)
        contexts = (replace(self.context, scope=AccountScope("https://other.example.test", self.context.scope.account_id)),
                    replace(self.context, scope=AccountScope(self.context.scope.server_url, str(uuid4()))),
                    replace(self.context, login_id=str(uuid4())), replace(self.context, device_id=str(uuid4())))
        for context in contexts:
            with self.subTest(context=context.device_id):
                self.assertIsNone(self.service.match_notice(notice_for(context, row)))
        self.assertIsNotNone(self.service.match_notice(notice_for(self.context, row)))

    async def test_duplicate_flood_produces_one_hint_and_no_storage_transition(self):
        await self.send()
        row = self.repository.get(self.local_id, DEVICE)
        notice = notice_for(self.context, row)
        self.assertIsNotNone(self.service.match_notice(notice))
        for _ in range(5000):
            self.assertIsNone(self.service.match_notice(notice))
        self.assertEqual(self.repository.get(self.local_id, DEVICE), row)

    async def test_queued_unattempted_ciphertext_has_no_reference_ticket(self):
        row = self.repository.enqueue(self.local_id, prepared(self.context))
        self.assertIsNone(self.service.match_notice(notice_for(self.context, row)))
        self.assertEqual(self.repository.get(self.local_id, DEVICE), row)

    async def test_echo_confirmation_wins_over_late_error_and_drops_ticket(self):
        await self.send()
        row = self.repository.get(self.local_id, DEVICE)
        await self.service.accept_echo(FrameReceived(self.context, echo(row.prepared_for(self.context))))
        stored = self.repository.get(self.local_id, DEVICE)
        self.assertEqual(stored.state, OutboxState.STORED)
        self.assertIsNone(self.service.match_notice(notice_for(self.context, row)))
        self.assertEqual(self.repository.get(self.local_id, DEVICE), stored)

    async def test_timeout_expires_the_ticket_without_accepting_a_late_reference(self):
        self.service._timeout = .01
        await self.send()
        timer = self.service._timers.get(self.local_id)
        if timer is not None:
            await timer
        row = self.repository.get(self.local_id, DEVICE)
        self.assertEqual(row.state, OutboxState.UNKNOWN)
        self.assertIsNone(self.service.match_notice(notice_for(self.context, row)))
        self.assertEqual(self.repository.get(self.local_id, DEVICE), row)

    async def test_new_connection_owner_does_not_reuse_the_previous_ticket(self):
        await self.send()
        row = self.repository.get(self.local_id, DEVICE)
        await self.service.close()
        self.service = OutboxService(self.context, self.repository, self.messenger, is_current=lambda _: True)
        self.assertIsNone(self.service.match_notice(notice_for(self.context, row)))

    async def test_peer_revocation_drops_only_that_peers_hint_ticket(self):
        await self.send()
        row = self.repository.get(self.local_id, DEVICE)
        other_id, other_user, other_device, other_session = (str(uuid4()) for _ in range(4))
        await self.service.send(local_id=other_id, session_id=other_session, peer_user_id=other_user,
                                peer_device_id=other_device, plaintext=b"independent peer")
        other = self.repository.get(other_id, DEVICE)
        self.service.prevent_peer(BOB, PEER_DEVICE)
        self.assertIsNone(self.service.match_notice(notice_for(self.context, row)))
        self.assertEqual(self.service.match_notice(notice_for(self.context, other)).local_id, other_id)
        self.assertEqual(self.repository.get(self.local_id, DEVICE), row)
        self.assertEqual(self.repository.get(other_id, DEVICE), other)

    async def test_hint_capacity_evicts_hints_without_changing_old_outbox_rows(self):
        for _ in range(65):
            await self.service.send(local_id=str(uuid4()), session_id=str(uuid4()), peer_user_id=BOB,
                                    peer_device_id=PEER_DEVICE, plaintext=b"bounded hints")
        self.assertEqual(len(self.service._notice_items), 64)
        rows = [self.repository.get(item.local_id, DEVICE) for item in self.repository.list_items(DEVICE)]
        self.assertEqual(len(rows), 65)
        self.assertTrue(all(row.state is OutboxState.SENDING and row.attempt_count == 1 for row in rows))
        self.assertEqual((self.messenger.encryptions, len(self.messenger.sent)), (65, 65))

    async def test_various_error_codes_are_hints_and_never_settle_or_resend(self):
        for code in ("server_error", "duplicate_sequence", "device_revoked", "future_code"):
            with self.subTest(code=code):
                identifier = str(uuid4())
                await self.service.send(local_id=identifier, session_id=str(uuid4()), peer_user_id=BOB,
                                        peer_device_id=PEER_DEVICE, plaintext=b"opaque")
                row = self.repository.get(identifier, DEVICE)
                self.assertEqual(self.service.match_notice(notice_for(self.context, row, code=code)).code, code)
                self.assertEqual(self.repository.get(identifier, DEVICE), row)
