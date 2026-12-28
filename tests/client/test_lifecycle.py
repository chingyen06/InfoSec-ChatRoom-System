"""Lifecycle integration with real Member 3 adapters and offline fixture wires."""

import asyncio
import json
import threading
import unittest
import uuid
from pathlib import Path
from unittest.mock import AsyncMock, patch

from client.application.auth import AuthenticationRequired, StaleOperationError
from client.application.handshakes import HandshakeError
from client.application.context import ApplicationContractError
from client.application.directory import DirectoryService
from client.application.events import ConnectionChanged, ConnectionState, FailureCode, FrameReceived, OperationFailed
from client.application.identity import DeviceIdentity
from client.application.lifecycle import ContentStatus, LifecycleStatus, MessagingLifecycle
from client.application.messaging_events import HandshakeProgress, PlaintextReceived, RemoteNotice
from client.application.receive_events import ReceiveOutcome
from client.config import ClientSettings
from client.domain.receiving import ReceiveStatus
from client.protocol.errors import ProtocolError
from client.protocol.messaging_adapter import MessagingAdapter
from client.storage.database import LocalDatabase
from client.storage.devices import DeviceRepository
from client.storage.outbox import OutboxRepository, OutboxState
from client.storage.receiving import ReceiveRepository
from client.storage.migrations import LocalDatabaseError
from client.transport.http_client import HttpResponseError
from client.transport.websocket_backend import WebSocketFailure
from tests.client import test_handshakes as handshake_fixtures
from tests.client import test_outbox as storage_fixtures
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER
from tests.client.test_sender_echo import echo

SECRET = b"lifecycle plaintext must disappear at retirement"


class ExistingIdentity:
    def __init__(self, context):
        self.identity = DeviceIdentity(context.scope, context.device_id, "fixture-reference-x", "fixture-reference-e")

    async def load_identity(self, scope):
        return self.identity if self.identity is not None and self.identity.scope == scope else None


class LifecycleFixture:
    async def asyncSetUp(self):
        self.harness = handshake_fixtures.HandshakeServiceTests()
        await self.harness.asyncSetUp()
        await self.harness.a.close()
        self.auth = self.harness.auths[0]
        self.context = self.auth.current_session.context.stamp
        self.database = LocalDatabase(Path(self.harness.temporary.name) / "lifecycle.sqlite3")
        storage_fixtures.seed(self.database, self.context)
        self.identity = ExistingIdentity(self.context)
        self.security = self.harness.security[0]
        self.settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.harness.temporary.name)
        self.wires, self.collected = [], []
        self.owner = MessagingLifecycle(self.auth, self.database, DirectoryService(self.auth, self.database),
                                        identity_provider=self.identity, security_provider=self.security,
                                        transport_factory=self.make_wire)

    def make_wire(self, settings, *, event_sink):
        wire = handshake_fixtures.MemoryWire()
        wire.event_sink = event_sink
        wire.peer = self.harness.wires[1]
        self.harness.wires[1].peer = wire
        self.wires.append(wire)
        return wire

    async def asyncTearDown(self):
        await self.owner.close()
        await self.harness.asyncTearDown()

    async def start(self):
        view = await self.owner.start(self.settings)
        self.assertEqual(view.status, LifecycleStatus.CONNECTED)
        return view

    def collect(self):
        self.collected.extend(self.owner.drain_events())
        return self.collected

    async def establish(self):
        await self.start()
        await self.harness.b.prepare_peer("alice", DEVICE)
        progress = await self.owner.handshake("bob", PEER_DEVICE)
        sid = progress.session.session_id
        await self.harness.until(lambda: any(isinstance(event, HandshakeProgress) and event.session.session_id == sid
                                            and event.session.state == "active" for event in self.collect()))
        return sid

    async def peer_message(self, sid):
        frame = await self.harness.b.prepare_message(session_id=sid, peer_user_id=ALICE, peer_device_id=DEVICE, plaintext=SECRET)
        await self.harness.b.send_prepared(frame)
        await self.harness.until(lambda: any(isinstance(event, ReceiveOutcome) and event.status == ReceiveStatus.DELIVERED
                                            for event in self.collect()))
        return next(event.message_id for event in reversed(self.collected)
                    if isinstance(event, ReceiveOutcome) and event.status == ReceiveStatus.DELIVERED)

class LifecycleTests(LifecycleFixture, unittest.IsolatedAsyncioTestCase):
    async def test_peer_invalidation_waits_for_crypto_and_does_not_retire_shared_adapter(self):
        sid = await self.establish()
        run, runtime_id = self.owner._run, self.owner.view.runtime_id
        adapter = self.security.adapters[-1]
        entered, release = threading.Event(), threading.Event()
        original = adapter.encrypt_for_peer
        def delayed(**intent):
            entered.set()
            if not release.wait(10):
                raise AssertionError("Crypto fixture not released")
            return original(**intent)
        with patch.object(adapter, "encrypt_for_peer", delayed), patch.object(adapter, "close", wraps=adapter.close) as close:
            sending = asyncio.create_task(self.owner.send(local_id=str(uuid.uuid4()), session_id=sid,
                peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=SECRET))
            try:
                await self.harness.until(entered.is_set)
                self.owner.prevent_peer(BOB, PEER_DEVICE)
                draining = asyncio.create_task(self.owner.invalidate_peer(BOB, PEER_DEVICE))
                await asyncio.sleep(0)
                self.assertFalse(sending.done())
                self.assertFalse(draining.done())
                self.assertTrue(run.alive)
                self.assertEqual(self.owner.view.runtime_id, runtime_id)
            finally:
                release.set()
            await sending
            await draining
            close.assert_not_called()
        self.assertFalse(run.handshake._bridge._closed)
        self.assertEqual(adapter.get_session_info(sid).state.value, "closed")
        self.assertEqual(OutboxRepository(self.database, self.context.scope).list_items(DEVICE), ())

    async def test_peer_preparation_cannot_install_late_approval_after_revocation(self):
        await self.start()
        self.security.delayed = True
        preparing = asyncio.create_task(self.owner.prepare_peer("bob", PEER_DEVICE))
        try:
            await asyncio.wait_for(self.security.started.wait(), 2)
            self.owner.prevent_peer(BOB, PEER_DEVICE)
        finally:
            self.security.release.set()
        with self.assertRaises(HandshakeError):
            await preparing
        await self.owner.invalidate_peer(BOB, PEER_DEVICE)
        service = self.owner._run.handshake
        self.assertFalse(service._keys._entries)
        self.assertFalse(service._renewals)
        self.assertFalse(service._bridge._closed)

    async def test_missing_formal_provider_never_opens_socket_or_generates_identity(self):
        self.owner._security = None
        view = await self.owner.start(self.settings)
        self.assertEqual(view.status, LifecycleStatus.NOT_CONFIGURED)
        self.assertEqual(self.wires, [])

    async def test_start_is_idempotent_for_same_live_binding(self):
        first = await self.start()
        second = await self.start()
        self.assertEqual(first.runtime_id, second.runtime_id)
        self.assertEqual(len(self.wires), 1)

    async def test_stop_restart_uses_fresh_adapter_session_and_keeps_original_outbox_frame(self):
        sid = await self.establish()
        old_view = self.owner.view
        local_id = str(uuid.uuid4())
        await self.owner.send(local_id=local_id, session_id=sid, peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"saved ciphertext")
        repository = OutboxRepository(self.database, self.context.scope)
        original = repository.get(local_id, DEVICE)
        old_adapter = self.security.adapters[-1]
        with patch.object(old_adapter, "close", wraps=old_adapter.close) as close:
            await self.owner.stop()
            self.assertTrue(close.called)
        self.assertTrue(self.wires[0].closes)
        new_sid = await self.establish()
        self.assertNotEqual(new_sid, sid)
        self.assertNotEqual(self.owner.view.runtime_id, old_view.runtime_id)
        current = repository.get(local_id, DEVICE)
        self.assertEqual((current.frame_json, current.session_id, current.sequence, current.state),
                         (original.frame_json, sid, original.sequence, OutboxState.UNKNOWN))
        new_adapter = self.security.adapters[-1]
        with self.assertRaises(ProtocolError):
            new_adapter.get_session_info(sid)
        await self.owner.retry_send(local_id)
        self.assertEqual(self.wires[-1].sent[-1], original.frame_json)
        self.assertEqual(new_adapter.get_session_info(new_sid).sent_count, 0)
        self.assertEqual(repository.get(local_id, DEVICE).attempt_count, 2)

    async def test_old_echo_after_restart_is_confirmed_without_any_active_crypto_session(self):
        sid = await self.establish()
        local_id = str(uuid.uuid4())
        await self.owner.send(local_id=local_id, session_id=sid, peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"old frame")
        await self.owner.stop()
        await self.start()
        repository = OutboxRepository(self.database, self.context.scope)
        record = repository.get(local_id, DEVICE)
        adapter = self.security.adapters[-1]
        with patch.object(adapter, "receive_frame", side_effect=AssertionError("old Echo entered crypto")):
            await self.wires[-1].queue.put(FrameReceived(self.context, echo(record.prepared_for(self.context))))
            await self.harness.until(lambda: repository.get(local_id, DEVICE).state == OutboxState.STORED)
        self.assertEqual((await self.owner.local_content(repository.get(local_id, DEVICE).server_message_id)).value.status,
                         ContentStatus.MISSING_KEYS)

    async def test_logout_clears_memory_immediately_and_historical_decrypted_flag_is_not_plaintext(self):
        sid = await self.establish()
        message_id = await self.peer_message(sid)
        self.assertEqual((await self.owner.local_content(message_id)).value.plaintext, SECRET)
        old_run = self.owner._run
        self.auth.logout()
        self.assertFalse(old_run.alive)
        self.assertEqual(old_run.plaintext, {})
        self.assertEqual(self.owner.drain_events(), ())
        with self.assertRaises(AuthenticationRequired):
            await self.owner.local_content(message_id)
        await self.owner.stop()
        login = await self.auth.login("alice", "fixture-password")
        self.auth.bind_device(login.context.stamp, DEVICE)
        await self.start()
        content = (await self.owner.local_content(message_id)).value
        self.assertEqual((content.status, content.plaintext), (ContentStatus.MISSING_KEYS, None))
        self.assertEqual(ReceiveRepository(self.database, self.context.scope).get(DEVICE, message_id).decryption_state, "decrypted")
        self.assertNotIn(SECRET, self.database.path.read_bytes())

    async def test_device_binding_round_trip_retires_old_runtime_even_when_stamp_matches_again(self):
        sid = await self.establish()
        await self.peer_message(sid)
        old = self.owner._run
        event = next(event for event in self.collected if isinstance(event, PlaintextReceived))
        original = self.auth.current_session.context.stamp
        unbound = self.auth.bind_device(original, None)
        self.auth.bind_device(unbound, DEVICE)
        self.assertEqual(self.auth.current_session.context.stamp, original)
        self.assertFalse(old.accepts(original))
        with self.assertRaises(StaleOperationError):
            old.publish(event)
        await self.start()
        self.assertNotEqual(self.owner.view.runtime_id, old.runtime_id)
        self.assertEqual(self.owner._run.plaintext, {})

    async def test_direct_account_change_stops_old_resources_without_waiting_for_ui(self):
        await self.start()
        old = self.owner._run
        await self.auth.login("bob", "fixture-password")
        self.assertFalse(old.alive)
        await self.owner.stop()
        self.assertTrue(self.wires[0].closes)
        self.assertEqual((await self.owner.start(self.settings)).status, LifecycleStatus.IDENTITY_UNAVAILABLE)
        self.assertEqual(len(self.wires), 1)

    async def test_current_http_401_retires_messaging_and_requires_reauthentication(self):
        await self.start()
        async def expired(method, path, kwargs):
            raise HttpResponseError(401, "private detail", ())
        self.harness.clients[0].handler = expired
        with self.assertRaises(AuthenticationRequired):
            await self.auth.request("GET", "/devices")
        self.assertEqual(self.owner.view.status, LifecycleStatus.REAUTH_REQUIRED)
        await self.owner.stop()
        self.assertTrue(self.wires[0].closes)

    async def test_transport_authentication_failure_is_authoritative_but_unsigned_notice_is_not(self):
        await self.start()
        run = self.owner._run
        run.publish(RemoteNotice(self.context, "error", None, None, "device_revoked"))
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTED)
        self.assertIsNotNone(self.auth.current_session)
        run.publish(OperationFailed(self.context, FailureCode.AUTHENTICATION_REQUIRED))
        self.assertIsNone(self.auth.current_session)
        self.assertEqual(self.owner.view.status, LifecycleStatus.REAUTH_REQUIRED)

    async def test_connection_loss_retires_adapter_instead_of_reusing_it_on_reconnect(self):
        first = await self.start()
        self.wires[0].event_sink.publish(ConnectionChanged(self.context, ConnectionState.DISCONNECTED))
        self.assertEqual(self.owner.view.status, LifecycleStatus.CONNECTION_LOST)
        second = await self.start()
        self.assertNotEqual(first.runtime_id, second.runtime_id)
        self.assertTrue(self.wires[0].closes)
        self.assertEqual(len(self.wires), 2)

    async def test_explicit_peer_invalidation_clears_plaintext_batches_and_core_sessions(self):
        sid = await self.establish()
        message_id = await self.peer_message(sid)
        old_view = self.owner.view
        await self.owner.invalidate_peer(BOB, PEER_DEVICE)
        self.assertEqual(self.owner.view.runtime_id, old_view.runtime_id)
        self.assertEqual(self.security.adapters[-1].get_session_info(sid).state.value, "closed")
        self.assertEqual((await self.owner.local_content(message_id)).value.status, ContentStatus.MISSING_KEYS)
        self.assertFalse(any(isinstance(event, PlaintextReceived) for event in self.owner.drain_events()))
        with self.assertRaises(ApplicationContractError):
            await self.owner.handshake("bob", PEER_DEVICE)

    async def test_logout_synchronously_discards_retained_post_crypto_db_failure_receipt(self):
        sid = await self.establish()
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            frame = await self.harness.b.prepare_message(session_id=sid, peer_user_id=ALICE, peer_device_id=DEVICE, plaintext=SECRET)
            await self.harness.b.send_prepared(frame)
            await self.harness.until(lambda: any(isinstance(event, ReceiveOutcome) and event.status == ReceiveStatus.STATE_SAVE_FAILED
                                                for event in self.collect()))
        run = self.owner._run
        self.assertTrue(run.receiving._completions)
        self.auth.logout()
        self.assertEqual(run.receiving._completions, {})
        self.assertEqual(run.plaintext, {})
        self.assertEqual(self.owner.drain_events(), ())

    async def test_peer_invalidation_prevents_late_receipt_retry_from_delivering_plaintext(self):
        sid = await self.establish()
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            frame = await self.harness.b.prepare_message(session_id=sid, peer_user_id=ALICE, peer_device_id=DEVICE, plaintext=SECRET)
            await self.harness.b.send_prepared(frame)
            await self.harness.until(lambda: any(isinstance(event, ReceiveOutcome) and event.status == ReceiveStatus.STATE_SAVE_FAILED
                                                for event in self.collect()))
        message_id = next(event.message_id for event in self.collected if isinstance(event, ReceiveOutcome)
                          and event.status == ReceiveStatus.STATE_SAVE_FAILED)
        await self.owner.invalidate_peer(BOB, PEER_DEVICE)
        self.assertEqual((await self.owner.retry_receive_state(message_id)).status, ReceiveStatus.RECOVERY_REQUIRED)
        self.assertFalse(any(isinstance(event, PlaintextReceived) for event in self.owner.drain_events()))

    async def test_explicit_local_revocation_unbinds_device_and_prevents_restart(self):
        await self.start()
        view = await self.owner.revoke_local_device()
        self.assertEqual(view.status, LifecycleStatus.REVOKED)
        self.assertIsNone(self.auth.current_session.context.device_id)
        self.assertEqual(DeviceRepository(self.database, self.context.scope).get_status(DEVICE), "revoked")
        self.assertEqual((await self.owner.start(self.settings)).status, LifecycleStatus.REVOKED)
        self.assertEqual(len(self.wires), 1)

    async def test_cached_revocation_prevents_socket_open_even_with_existing_identity(self):
        DeviceRepository(self.database, self.context.scope).clear_current(DEVICE, status="revoked")
        self.assertEqual((await self.owner.start(self.settings)).status, LifecycleStatus.REVOKED)
        self.assertEqual(self.wires, [])

    async def test_cancelled_revocation_write_is_drained_before_any_replacement_start(self):
        await self.start()
        started, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        original = DeviceRepository.clear_current

        def delayed(repository, *args, **kwargs):
            loop.call_soon_threadsafe(started.set)
            if not release.wait(3):
                raise RuntimeError("fixture not released")
            return original(repository, *args, **kwargs)

        with patch.object(DeviceRepository, "clear_current", delayed):
            revoking = asyncio.create_task(self.owner.revoke_local_device())
            restarting = None
            try:
                await asyncio.wait_for(started.wait(), 1)
                revoking.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await revoking
                restarting = asyncio.create_task(self.owner.start(self.settings))
                await asyncio.sleep(.01)
                self.assertFalse(restarting.done())
            finally:
                release.set()
            self.assertEqual((await asyncio.wait_for(restarting, 2)).status, LifecycleStatus.IDENTITY_UNAVAILABLE)
        self.assertEqual(DeviceRepository(self.database, self.context.scope).get_status(DEVICE), "revoked")
        self.assertEqual(len(self.wires), 1)

    async def test_public_cleanup_reconciles_closed_core_session_and_removes_plaintext(self):
        sid = await self.establish()
        message_id = await self.peer_message(sid)
        adapter = self.security.adapters[-1]
        adapter.close_session(sid)
        with patch.object(adapter, "cleanup_inactive", wraps=adapter.cleanup_inactive) as cleanup:
            self.assertIn(sid, await self.owner.cleanup_inactive())
            self.assertTrue(cleanup.called)
        self.assertEqual((await self.owner.local_content(message_id)).value.status, ContentStatus.MISSING_KEYS)

    async def test_actual_expiration_is_cleaned_without_restoring_old_session_keys(self):
        async def short_lived(identity, resolver):
            adapter = MessagingAdapter(scope=identity.scope, local_device_id=identity.device_id,
                                       signing_private_key=self.harness.signing[ALICE], resolve_key=resolver, lifetime_seconds=1)
            self.security.adapters.append(adapter)
            return adapter
        with patch.object(self.security, "create_adapter", short_lived):
            sid = await self.establish()
        await asyncio.sleep(1.03)
        self.assertIn(sid, await self.owner.cleanup_inactive())
        with self.assertRaises(ProtocolError):
            self.security.adapters[-1].get_session_info(sid)

    async def test_periodic_cleanup_stops_when_runtime_stops(self):
        self.owner._interval = .02
        await self.start()
        handshake = self.owner._run.handshake
        with patch.object(handshake, "cleanup_inactive", new_callable=AsyncMock, return_value=()) as cleanup:
            await self.harness.until(lambda: cleanup.call_count > 0)
            await self.owner.stop()
            count = cleanup.call_count
            await asyncio.sleep(.04)
            self.assertEqual(cleanup.call_count, count)

    async def test_close_failure_blocks_replacement_until_cleanup_succeeds(self):
        await self.start()
        handshake = self.owner._run.handshake
        with patch.object(handshake, "close", new_callable=AsyncMock, side_effect=RuntimeError("private close detail")):
            self.assertEqual((await self.owner.stop()).status, LifecycleStatus.CLOSE_FAILED)
            self.assertEqual((await self.owner.start(self.settings)).status, LifecycleStatus.CLOSE_FAILED)
            self.assertEqual(len(self.wires), 1)
        await self.owner.stop()
        await self.start()
        self.assertEqual(len(self.wires), 2)

    async def test_failed_connect_closes_created_adapter_and_does_not_leave_active_owner(self):
        original = self.make_wire
        def failing(settings, *, event_sink):
            wire = original(settings, event_sink=event_sink)
            wire.connect = AsyncMock(side_effect=WebSocketFailure("network"))
            return wire
        self.owner._transport_factory = failing
        self.assertEqual((await self.owner.start(self.settings)).status, LifecycleStatus.FAILED)
        self.assertIsNone(self.owner._run)
        self.assertTrue(self.wires[0].closes)

    async def test_cancelled_stop_cannot_let_restart_overtake_old_sqlite_write(self):
        sid = await self.establish()
        started, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        original = OutboxRepository.enqueue
        local_id = str(uuid.uuid4())

        def delayed(repository, *args):
            loop.call_soon_threadsafe(started.set)
            if not release.wait(3):
                raise RuntimeError("fixture not released")
            return original(repository, *args)

        with patch.object(OutboxRepository, "enqueue", delayed):
            sending = asyncio.create_task(self.owner.send(local_id=local_id, session_id=sid, peer_user_id=BOB,
                                                          peer_device_id=PEER_DEVICE, plaintext=b"in flight ciphertext"))
            restarting = None
            try:
                await asyncio.wait_for(started.wait(), 1)
                stopping = asyncio.create_task(self.owner.stop())
                await asyncio.sleep(.01)
                self.assertFalse(stopping.done())
                stopping.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await stopping
                restarting = asyncio.create_task(self.owner.start(self.settings))
                await asyncio.sleep(.01)
                self.assertFalse(restarting.done())
            finally:
                release.set()
            with self.assertRaises((asyncio.CancelledError, StaleOperationError)):
                await sending
            self.assertEqual((await asyncio.wait_for(restarting, 2)).status, LifecycleStatus.CONNECTED)
        record = OutboxRepository(self.database, self.context.scope).get(local_id, DEVICE)
        self.assertEqual((record.state, record.attempt_count), (OutboxState.PENDING, 0))
        self.assertFalse(any(json.loads(frame)["type"] == "message" for frame in self.wires[0].sent))
