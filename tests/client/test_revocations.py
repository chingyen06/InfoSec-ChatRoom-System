import asyncio
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import AsyncMock, patch
from uuid import uuid4

from client.application.auth import StaleOperationError
from client.application.formal import formal_application
from client.application.revocations import RevocationError
from client.application.revocation_policy import RevocationBlocked
from client.config import ClientSettings
from client.device.identity import DeviceError
from client.device.secure import RevokedKeys, SecureDeviceProvider
from client.device.trust import TrustError, TrustState
from client.device.trust_store import TrustStore
from client.storage.devices import DeviceRepository
from client.storage.messages import MessageStorageError
from client.storage.outbox import OutboxRepository
from client.storage.revocations import DeliveryBlocked, RevocationRepository
from client.transport.http_client import HttpTransportError
from tests.client.device_key_fixtures import SECRET
from tests.client.test_outbox import prepared
from tests.client.test_schema_v2 import DEVICE, SERVER
from tests.client.trust_fixtures import TrustRest, peer


class RevocationRest(TrustRest):
    def __init__(self):
        super().__init__()
        self.deletes, self.delete_error = [], None

    async def respond(self, method, path, kwargs):
        if method == "DELETE" and path.startswith("/devices/"):
            device_id = path.removeprefix("/devices/")
            self.deletes.append(device_id)
            record = next(item for item in self.devices if item["id"] == device_id)
            record["status"] = "revoked"
            if self.delete_error:
                raise self.delete_error
            return dict(record)
        return await super().respond(method, path, kwargs)


class RevocationTests(unittest.IsolatedAsyncioTestCase):
    async def test_peer_revocation_preserves_shared_provider_and_does_not_stop_runtime(self):
        await self.peer_ready()
        preview = (await self.app.peer_revocation_view(self.rest.peer.user_id, self.rest.peer.device_id, origin=self.context)).value
        bundle = self.app._device_integrations._bundle
        with patch.object(self.app._device_integrations, "retire", wraps=self.app._device_integrations.retire) as retire, \
             patch.object(self.app._messaging, "prevent_traffic", wraps=self.app._messaging.prevent_traffic) as stop:
            result = (await self.app.revoke_peer_trust(preview.ticket, confirmed=True, origin=self.context)).value
        self.assertTrue(result.accepted and result.trust)
        retire.assert_not_called()
        stop.assert_not_called()
        self.assertIs(self.app._device_integrations._bundle, bundle)

    async def test_peer_database_failure_retains_independent_stop_and_shared_provider(self):
        await self.peer_ready()
        preview = (await self.app.peer_revocation_view(self.rest.peer.user_id, self.rest.peer.device_id, origin=self.context)).value
        bundle = self.app._device_integrations._bundle
        await self.app._device_integrations.confirm_key(self.context.scope, replace(self.rest.peer, username="bob"))
        peer_id = self.rest.peer.user_id, self.rest.peer.device_id
        self.assertIn(peer_id, bundle.trust._leases)
        with patch.object(RevocationRepository, "peer", side_effect=MessageStorageError("fixture")):
            result = (await self.app.revoke_peer_trust(preview.ticket, confirmed=True, origin=self.context)).value
        self.assertTrue(result.accepted)
        self.assertFalse(result.trust)
        self.assertIs(self.app._device_integrations._bundle, bundle)
        self.assertNotIn(peer_id, bundle.trust._leases)
        self.assertFalse(self.app._revocation_policy.allowed(self.context, self.rest.peer.user_id, self.rest.peer.device_id))
        self.assertTrue(self.app._revocation_policy.allowed(self.context, self.rest.second.user_id, self.rest.second.device_id))
        await self.reopen()
        await self.app.unlock_device_keys(SECRET)
        self.context = (await self.app.initialize_device()).context
        self.assertFalse(self.app._revocation_policy.allowed(self.context, self.rest.peer.user_id, self.rest.peer.device_id))

    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m234-revocation-")
        self.addCleanup(self.temporary.cleanup)
        self.root, self.rest = Path(self.temporary.name), RevocationRest()
        self.config = ClientSettings.from_env({}, rest_url=SERVER, data_dir=str(self.root))
        self.app = formal_application(self.config, server_id="configured", client_factory=lambda _: self.rest)
        await self.app.login(SERVER, "alice", "login-password")
        await self.app.create_device_keys("Alice", SECRET)
        self.context = (await self.app.initialize_device()).context

    async def asyncTearDown(self):
        await self.app.close()

    async def peer_ready(self):
        await self.app.initialize_trust(origin=self.context)
        inspection = (await self.app.inspect_device_trust("bob", self.rest.peer.device_id, origin=self.context)).value
        await self.app.approve_device_trust(inspection.ticket, self.rest.evidence, confirmed=True, origin=self.context)

    def current(self):
        return self.app._auth.current_session.context.stamp

    async def reopen(self):
        await self.app.close()
        self.app = formal_application(self.config, server_id="configured", client_factory=lambda _: self.rest)
        await self.app.login(SERVER, "alice", "login-password")

    async def test_local_confirmation_and_exact_target_sdk_revocation(self):
        other = str(uuid4())
        DeviceRepository(self.app._database, self.context.scope).save_current(other, "other", "x", "e", "xr", "er")
        with self.assertRaises(RevocationError):
            await self.app.revoke_local_device(DEVICE, origin=self.context)
        view = (await self.app.revoke_local_device(DEVICE, confirmed=True, origin=self.context)).value
        self.assertTrue(view.accepted and view.keys and view.metadata)
        self.assertEqual(view.server, "not_requested")
        self.assertEqual(self.rest.deletes, [])
        self.assertIsNone(self.current().device_id)
        self.assertEqual(DeviceRepository(self.app._database, self.context.scope).get_status(other), "active")
        self.assertEqual(DeviceRepository(self.app._database, self.context.scope).get_status(DEVICE), "revoked")
        with self.assertRaises(RevokedKeys):
            await SecureDeviceProvider(self.app._device_integrations.key_access.root, lambda _: SECRET).load_identity(self.context.scope)
        with self.assertRaises(RevocationBlocked):
            await self.app.initialize_device()

    async def test_vault_failure_remains_blocked_after_restart_and_can_finish(self):
        with patch.object(SecureDeviceProvider, "revoke", side_effect=DeviceError("private detail")):
            pending = (await self.app.revoke_local_device(DEVICE, confirmed=True, origin=self.context)).value
        self.assertTrue(pending.accepted and pending.metadata)
        self.assertFalse(pending.keys)
        await self.reopen()
        with self.assertRaises(RevocationBlocked):
            await self.app.initialize_device()
        self.assertEqual((await self.app.device_key_view()).value.status, "revoked")
        view = (await self.app.revoke_local_device(DEVICE, confirmed=True, secret=SECRET, origin=self.current())).value
        self.assertTrue(view.accepted and view.keys and view.metadata)
        self.assertFalse(self.app._device_integrations.key_access.is_unlocked(self.current()))

    async def test_server_response_unknown_and_retry_does_not_repeat_sdk_revoke(self):
        self.rest.delete_error = HttpTransportError("network")
        pending = (await self.app.revoke_local_device(DEVICE, confirmed=True, server=True, origin=self.context)).value
        self.assertTrue(pending.keys)
        self.assertEqual(pending.server, "unknown")
        self.rest.delete_error = None
        with patch.object(SecureDeviceProvider, "revoke", new_callable=AsyncMock) as sdk:
            done = (await self.app.revoke_local_device(DEVICE, confirmed=True, server=True, origin=self.current())).value
        sdk.assert_not_called()
        self.assertEqual(done.server, "confirmed")
        self.assertEqual(self.rest.deletes, [DEVICE, DEVICE])

    async def test_sqlite_failure_keeps_independent_stop_without_entering_sdk_or_rest(self):
        with patch.object(RevocationRepository, "begin_local", side_effect=MessageStorageError("fixture")), \
             patch.object(SecureDeviceProvider, "revoke", new_callable=AsyncMock) as sdk:
            view = (await self.app.revoke_local_device(DEVICE, confirmed=True, server=True, origin=self.context)).value
        self.assertTrue(view.accepted)
        self.assertFalse(view.keys)
        sdk.assert_not_called()
        self.assertEqual(self.rest.deletes, [])
        with self.assertRaises(RevocationBlocked):
            await self.app.initialize_device()
        await self.reopen()
        with self.assertRaises(RevocationBlocked):
            await self.app.initialize_device()

    async def test_cancel_after_acceptance_still_owns_and_finishes_sdk_work(self):
        entered, release = asyncio.Event(), asyncio.Event()
        original = SecureDeviceProvider.revoke
        async def delayed(provider, identity):
            entered.set()
            await release.wait()
            return await original(provider, identity)
        with patch.object(SecureDeviceProvider, "revoke", delayed):
            request = asyncio.create_task(self.app.revoke_local_device(DEVICE, confirmed=True, origin=self.context))
            try:
                await asyncio.wait_for(entered.wait(), 15)
                request.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await request
                self.assertTrue(self.app._revocations._pending)
            finally:
                release.set()
            await self.app._revocations.drain()
        self.assertTrue((await self.app.local_revocation_view(origin=self.current())).value.keys)

    async def test_logout_during_sdk_work_cannot_revoke_the_new_account(self):
        entered, release = asyncio.Event(), asyncio.Event()
        original = SecureDeviceProvider.revoke
        async def delayed(provider, identity):
            entered.set()
            await release.wait()
            return await original(provider, identity)
        with patch.object(SecureDeviceProvider, "revoke", delayed):
            request = asyncio.create_task(self.app.revoke_local_device(DEVICE, confirmed=True, server=True, origin=self.context))
            await asyncio.wait_for(entered.wait(), 15)
            login = asyncio.create_task(self.app.login(SERVER, "bob", "other-password"))
            try:
                await asyncio.sleep(.02)
                self.assertFalse(login.done())
            finally:
                release.set()
            await asyncio.gather(request, login, return_exceptions=True)
        self.assertNotEqual(self.current().scope, self.context.scope)
        self.assertEqual(self.rest.deletes, [])
        self.assertIsNone((await self.app.local_revocation_view()).value.device_id)

    async def test_peer_offline_without_active_runtime_preserves_ciphertext_and_blocks_retry(self):
        await self.peer_ready()
        repository = OutboxRepository(self.app._database, self.context.scope)
        local_id = str(uuid4())
        frame = prepared(self.context)
        repository.enqueue(local_id, frame)
        preview = (await self.app.peer_revocation_view(self.rest.peer.user_id, self.rest.peer.device_id, origin=self.context)).value
        self.rest.handler = lambda *args: (_ for _ in ()).throw(HttpTransportError("network"))
        revoked = (await self.app.revoke_peer_trust(preview.ticket, confirmed=True, origin=self.context)).value
        self.assertTrue(revoked.accepted and revoked.trust)
        self.assertEqual(self.rest.deletes, [])
        with self.assertRaises(DeliveryBlocked):
            repository.claim(local_id, DEVICE, replay=True)
        saved = repository.get(local_id, DEVICE)
        self.assertEqual((saved.frame_json, saved.attempt_count), (frame.raw_frame, 0))
        self.assertTrue(self.app._revocation_policy.allowed(self.context, self.rest.second.user_id, self.rest.second.device_id))

    async def test_peer_store_failure_stays_blocked_after_restart_then_completes(self):
        await self.peer_ready()
        preview = (await self.app.peer_revocation_view(self.rest.peer.user_id, self.rest.peer.device_id, origin=self.context)).value
        with patch.object(TrustStore, "deny", side_effect=TrustError("fixture")):
            pending = (await self.app.revoke_peer_trust(preview.ticket, confirmed=True, origin=self.context)).value
        self.assertTrue(pending.accepted)
        self.assertFalse(pending.trust)
        await self.reopen()
        await self.app.unlock_device_keys(SECRET)
        self.context = (await self.app.initialize_device()).context
        inspected = (await self.app.inspect_device_trust("bob", self.rest.peer.device_id, origin=self.context)).value
        self.assertEqual(inspected.row.state, "revocation_pending")
        self.assertIsNone(inspected.ticket)
        preview = (await self.app.peer_revocation_view(self.rest.peer.user_id, self.rest.peer.device_id, origin=self.context)).value
        done = (await self.app.revoke_peer_trust(preview.ticket, confirmed=True, origin=self.context)).value
        self.assertTrue(done.trust)

    async def test_peer_revision_change_and_old_login_cannot_apply_confirmation(self):
        await self.peer_ready()
        preview = (await self.app.peer_revocation_view(self.rest.peer.user_id, self.rest.peer.device_id, origin=self.context)).value
        store = await self.app._device_integrations.trust_store(self.context)
        await store.deny(self.rest.peer.user_id, self.rest.peer.device_id, TrustState.BLOCKED)
        with self.assertRaises(StaleOperationError):
            await self.app.revoke_peer_trust(preview.ticket, confirmed=True, origin=self.context)
        self.assertEqual(RevocationRepository(self.app._database, self.context.scope).read()["peers"], {})

    async def test_key_change_prevents_archived_replay_after_new_manual_approval(self):
        await self.peer_ready()
        repository = OutboxRepository(self.app._database, self.context.scope)
        local_id, frame = str(uuid4()), prepared(self.context)
        repository.enqueue(local_id, frame)
        self.rest.peer, self.rest.evidence = peer(device_id=self.rest.peer.device_id)
        inspection = (await self.app.inspect_device_trust("bob", self.rest.peer.device_id, origin=self.context)).value
        self.assertEqual(inspection.row.state, "key_changed")
        await self.app.approve_device_trust(inspection.ticket, self.rest.evidence, confirmed=True, origin=self.context)
        with self.assertRaises(DeliveryBlocked):
            repository.claim(local_id, DEVICE, replay=True)
        self.assertEqual(repository.get(local_id, DEVICE).frame_json, frame.raw_frame)

    async def test_corrupt_durable_stop_cannot_be_ignored_on_restart(self):
        await self.app.revoke_local_device(DEVICE, confirmed=True, origin=self.context)
        stop_file, = self.root.rglob("member2-security-stops/*.json")
        stop_file.write_bytes(b"broken")
        await self.reopen()
        with self.assertRaises(MessageStorageError):
            await self.app.initialize_device()

    async def test_stop_file_alone_blocks_outbox_when_sqlite_intent_failed(self):
        repository = OutboxRepository(self.app._database, self.context.scope, self.app._device_integrations.key_access.root)
        local_id, frame = str(uuid4()), prepared(self.context)
        repository.enqueue(local_id, frame)
        with patch.object(RevocationRepository, "begin_local", side_effect=MessageStorageError("fixture")):
            view = (await self.app.revoke_local_device(DEVICE, confirmed=True, origin=self.context)).value
        self.assertTrue(view.accepted)
        self.assertFalse(view.keys)
        with self.assertRaises(DeliveryBlocked):
            repository.claim(local_id, DEVICE, replay=True)
        self.assertEqual(repository.get(local_id, DEVICE).frame_json, frame.raw_frame)
