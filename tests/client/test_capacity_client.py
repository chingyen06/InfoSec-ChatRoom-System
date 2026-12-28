"""Capacity rejection never retires other live sessions or their replay state."""

import unittest
from unittest.mock import patch
from uuid import uuid4

from client.application.diagnostic_events import DiagnosticKind, DiagnosticSummary
from client.application.events import FailureCode, OperationFailed
from client.application.handshake_events import HandshakeFailure, HandshakeIssue
from client.application.handshakes import HandshakeError
from client.application.lifecycle import LifecycleStatus
from client.application.outbox import SendStatus
from client.protocol.messaging_adapter import MessagingAdapter
from client.protocol.session import SessionRegistry
from client.protocol import ProtocolError
from client.storage.outbox import OutboxRepository
from client.ui.worker import error_notice
from tests.client.test_lifecycle import LifecycleFixture
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE


class CapacityClientTests(LifecycleFixture, unittest.IsolatedAsyncioTestCase):
    async def test_authoritative_auth_expiry_retires_sessions_then_requires_fresh_login_and_handshake(self):
        sid = await self.establish()
        identifier = str(uuid4())
        await self.owner.send(local_id=identifier, session_id=sid, peer_user_id=BOB,
                              peer_device_id=PEER_DEVICE, plaintext=b'expiry retains only original ciphertext')
        repository = OutboxRepository(self.database, self.context.scope)
        original = repository.get(identifier, DEVICE)
        previous, core = self.owner._run, self.security.adapters[-1]
        previous.publish(OperationFailed(self.context, FailureCode.AUTHENTICATION_REQUIRED))
        self.assertEqual(self.owner.view.status, LifecycleStatus.REAUTH_REQUIRED)
        self.assertIsNone(self.auth.current_session)
        await self.owner.drain_retired()
        with self.assertRaises(ProtocolError):
            core.get_session_info(sid)
        login = await self.auth.login('alice', 'manually-reentered')
        self.auth.bind_device(login.context.stamp, DEVICE)
        fresh = await self.establish()
        self.assertNotEqual(fresh, sid)
        self.assertNotEqual(self.owner.view.runtime_id, previous.runtime_id)
        current = repository.get(identifier, DEVICE)
        self.assertEqual((current.frame_json, current.session_id, current.sequence, current.attempt_count),
                         (original.frame_json, sid, original.sequence, 1))
        self.assertEqual(self.security.adapters[-1].get_session_info(fresh).sent_count, 0)

    async def test_real_pending_capacity_and_repeated_refusals_preserve_active_session(self):
        sid = await self.establish()
        run, runtime = self.owner._run, self.owner.view.runtime_id
        core = self.security.adapters[-1]
        self.wires[-1].peer = None  # The other peer does not answer these new handshakes.
        pending = [await self.owner.handshake('bob', PEER_DEVICE) for _ in range(64)]
        self.owner.drain_events()
        for _ in range(270):
            with self.assertRaises(HandshakeError) as raised:
                await self.owner.handshake('bob', PEER_DEVICE)
            self.assertEqual(raised.exception.reason, HandshakeFailure.RESOURCE_LIMIT)
        self.assertEqual(self.owner.view.runtime_id, runtime)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        self.assertFalse(run.handshake._bridge._closed)
        self.assertEqual(run.rejected, 0)
        events = self.owner.drain_events()
        self.assertEqual(sum(isinstance(event, HandshakeIssue) for event in events), 1)
        summary = next(event for event in events if isinstance(event, DiagnosticSummary))
        self.assertIn((DiagnosticKind.RESOURCE_LIMIT, 269), summary.counts)
        self.assertEqual(core.get_session_info(sid).state.value, 'active')
        self.assertEqual(len(run.handshake.session_snapshots()), 65)
        await self.owner.close_session(pending[0].session.session_id)
        await self.owner.handshake('bob', PEER_DEVICE)
        self.wires[-1].peer = self.harness.wires[1]
        # Data and replay counters of the pre-existing session still work.
        await self.peer_message(sid)
        self.assertEqual(core.get_session_info(sid).highest_received_sequence, 1)

    async def test_message_limit_returns_distinct_unsent_status_and_keeps_adapter(self):
        async def limited(identity, resolver):
            adapter = MessagingAdapter(scope=identity.scope, local_device_id=identity.device_id,
                signing_private_key=self.harness.signing[ALICE], resolve_key=resolver, max_messages=1)
            self.security.adapters.append(adapter)
            return adapter
        with patch.object(self.security, 'create_adapter', limited):
            sid = await self.establish()
        await self.owner.send(local_id=str(uuid4()), session_id=sid, peer_user_id=BOB,
                              peer_device_id=PEER_DEVICE, plaintext=b'first and only allowed send')
        identifier = str(uuid4())
        result = await self.owner.send(local_id=identifier, session_id=sid, peer_user_id=BOB,
                                       peer_device_id=PEER_DEVICE, plaintext=b'must not allocate another sequence')
        self.assertEqual(result.status, SendStatus.RESOURCE_LIMIT)
        self.assertEqual(result.attempt_count, 0)
        self.assertIsNone(await self.owner._run.outbox.inspect(identifier))
        self.assertEqual(self.security.adapters[-1].get_session_info(sid).sent_count, 1)
        self.assertFalse(self.owner._run.handshake._bridge._closed)
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        await self.peer_message(sid)

    async def test_public_limits_and_fixed_ui_error_are_not_guessed_from_error_text(self):
        self.assertEqual(SessionRegistry.MAX_SESSIONS, 256)
        self.assertEqual(SessionRegistry.MAX_USED_IDS, 65536)
        notice = error_notice(HandshakeError(HandshakeFailure.RESOURCE_LIMIT))
        self.assertIn('保留既有會話', notice.text)
        self.assertFalse(notice.login_required)
