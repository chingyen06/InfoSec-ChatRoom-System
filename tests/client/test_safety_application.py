import asyncio
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError
from client.application.device_initialization import DeviceInitStatus
from client.application.formal import formal_application
from client.application.handshakes import HandshakeError
from client.application.lifecycle import LifecycleStatus
from client.application.safety import SafetyBlocked, SafetyState
from client.config import ClientSettings
from client.device.identity import DeviceError
from client.device.secure import SecureDeviceProvider
from client.integrations.device_runtime import DeviceCleanupError
from client.device.trust_resolver import TrustResolver
from tests.client.device_key_fixtures import SECRET
from tests.client.test_auth import DelayedResponse
from tests.client.test_device_transport import AuthSocket
from tests.client.test_revocations import RevocationRest
from tests.client.test_schema_v2 import DEVICE, SERVER
from tests.client.test_websocket_client import Connector
from tests.client.trust_fixtures import peer


class SafetyApplicationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m235-safety-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.rest = RevocationRest()
        self.config = ClientSettings.from_env({}, rest_url=SERVER, data_dir=str(self.root))
        self.app = formal_application(self.config, server_id="configured-server", client_factory=lambda _: self.rest)
        self.context = (await self.app.login(SERVER, "alice", "login-password")).context

    async def asyncTearDown(self):
        await self.app.close()

    async def ready(self):
        await self.app.create_device_keys("Alice", SECRET)
        self.context = (await self.app.initialize_device()).context

    async def safety(self, *, probe=False):
        return (await self.app.client_safety(origin=self.context, probe=probe)).value

    async def connected(self):
        socket = AuthSocket(self.app._auth.current_session.context)
        socket.accept()
        self.connector = Connector(socket)
        replacement = patch("client.device.integration.connect_websocket", self.connector)
        replacement.start()
        self.addCleanup(replacement.stop)
        self.assertEqual((await self.app.start_messaging()).status, LifecycleStatus.CONNECTED)
        return socket

    async def test_uninitialized_and_locked_operations_never_open_transport(self):
        with patch("client.device.integration.connect_websocket") as connector:
            self.assertEqual((await self.safety()).state, SafetyState.LOCKED)
            with self.assertRaises(SafetyBlocked):
                await self.app.initialize_device()
            with self.assertRaises(SafetyBlocked):
                await self.app.start_messaging()
            await self.app.create_device_keys("Alice", SECRET)
            current = await self.safety()
            self.assertEqual(current.state, SafetyState.NOT_INITIALIZED)
            self.assertTrue(current.can_initialize)
            self.assertFalse(current.can_connect)
            with self.assertRaises(SafetyBlocked):
                await self.app.start_messaging()
            connector.assert_not_called()
            self.assertEqual(self.rest.registrations, 0)

    async def test_backup_not_configured_does_not_block_ready_messaging(self):
        await self.ready()
        current = await self.safety()
        self.assertEqual(current.state, SafetyState.READY)
        self.assertTrue(current.can_connect)
        self.assertFalse(current.can_backup)
        self.assertEqual((await self.app.create_backup("test.enc")).value.status, "not_configured")
        await self.connected()
        self.assertEqual((await self.safety()).state, SafetyState.CONNECTED)

    async def test_archive_consent_device_lock_and_preview_invalidation(self):
        await self.ready()
        secret = uuid4().bytes
        args = dict(origin=self.context, action="create", secret=secret)
        with self.assertRaises(ApplicationContractError):
            await self.app.manage_archive(**args)
        self.assertFalse(list(self.root.rglob("archive.v1")))
        await self.app.change_backup_key(origin=self.context, confirmed=True)
        await self.app.create_backup("prior.enc")
        preview = (await self.app.preview_restore("prior.enc")).value
        self.assertEqual((await self.app.manage_archive(**args, confirmed=True)).value, "enabled")
        self.assertEqual((await self.app.restore_backup("prior.enc", preview.preview_id)).value.status,
                         "preview_required")
        self.assertEqual((await self.app.chat_updates()).value.archive_state, "enabled")
        await self.app.lock_device_keys(origin=self.context)
        self.assertEqual((await self.app.chat_updates()).value.archive_state, "locked")
        self.assertIsNone(self.app._archives.repository(self.context))

    async def test_explicit_rotation_keeps_old_backups_and_invalidates_preview(self):
        await self.ready()
        with self.assertRaises(ApplicationContractError):
            await self.app.change_backup_key(origin=self.context)
        self.assertFalse(list(self.root.rglob("backup.v1")))
        self.assertEqual((await self.app.change_backup_key(origin=self.context, confirmed=True)).value.status,
                         "key_created")
        self.assertEqual((await self.app.create_backup("first.enc")).value.status, "backed_up")
        preview = (await self.app.preview_restore("first.enc")).value
        self.assertEqual(preview.status, "preview_ready")
        rotated = await self.app.change_backup_key(origin=self.context, confirmed=True, rotate=True)
        self.assertEqual(rotated.value.status, "key_rotated")
        stale = await self.app.restore_backup("first.enc", preview.preview_id)
        self.assertEqual(stale.value.status, "preview_required")
        preview = (await self.app.preview_restore("first.enc")).value
        self.assertEqual((await self.app.restore_backup("first.enc", preview.preview_id)).value.status, "restored")
        self.assertEqual((await self.app.create_backup("second.enc")).value.status, "backed_up")
        await self.app.lock_device_keys(origin=self.context)
        self.assertFalse((await self.app.client_safety()).value.can_backup)
        self.assertFalse(list(self.root.rglob("archive*")))

    async def test_unlock_failure_cannot_be_bypassed_by_direct_initialize_or_connect(self):
        await self.ready()
        result = await self.app.unlock_device_keys(b"wrong-dedicated-secret")
        self.context = result.context
        self.assertEqual((await self.safety()).state, SafetyState.UNLOCK_FAILED)
        self.rest.calls.clear()
        for operation in (self.app.initialize_device, self.app.start_messaging):
            with self.assertRaises(SafetyBlocked):
                await operation()
        self.assertEqual(self.rest.calls, [])
        self.assertEqual(self.rest.registrations, 1)

    async def test_lost_original_keys_halt_and_never_create_replacement(self):
        await self.ready()
        key_file, = self.root.rglob("keys.v1")
        original = key_file.read_bytes()
        key_file.unlink()
        current = await self.safety(probe=True)
        self.assertEqual(current.state, SafetyState.MISSING)
        self.assertFalse(current.can_initialize or current.can_connect)
        with self.assertRaises(SafetyBlocked):
            await self.app.initialize_device()
        self.assertFalse(key_file.exists())
        key_file.write_bytes(original)
        key_file.chmod(0o600)
        unlocked = await self.app.unlock_device_keys(SECRET)
        self.context = unlocked.context
        self.context = (await self.app.initialize_device()).context
        self.assertEqual((await self.safety()).state, SafetyState.READY)
        self.assertEqual(self.rest.registrations, 1)

    async def test_corrupt_keys_show_fixed_state_and_preserve_the_file(self):
        await self.ready()
        key_file, = self.root.rglob("keys.v1")
        key_file.write_bytes(b"malformed-private-data")
        current = await self.safety(probe=True)
        self.assertEqual(current.state, SafetyState.CORRUPT)
        self.assertFalse(current.can_connect or current.can_initialize)
        with self.assertRaises(SafetyBlocked):
            await self.app.start_messaging()
        self.assertEqual(key_file.read_bytes(), b"malformed-private-data")

    async def test_server_unavailable_is_not_local_permanent_revocation_and_requires_recheck(self):
        await self.ready()
        self.rest.devices[0]["status"] = "revoked"
        result = await self.app.initialize_device()
        self.context = result.context
        self.assertEqual(result.value.status, DeviceInitStatus.DEVICE_UNAVAILABLE)
        current = await self.safety()
        self.assertEqual(current.state, SafetyState.DEVICE_UNAVAILABLE)
        self.assertTrue(current.can_initialize)
        self.assertFalse(current.can_connect)
        self.assertEqual(self.app._revocation_policy._states[self.context.scope]["locals"], {})
        self.assertEqual(list(self.root.rglob("member2-security-stops/*.json")), [])
        self.rest.devices[0]["status"] = "active"
        self.context = (await self.app.initialize_device()).context
        self.assertEqual((await self.safety()).state, SafetyState.READY)
        self.assertEqual(self.rest.registrations, 1)

    async def test_device_authentication_failure_requires_explicit_recheck_before_retry(self):
        await self.ready()
        socket = AuthSocket(self.app._auth.current_session.context)
        socket.incoming.get_nowait()
        socket.incoming.put_nowait("invalid-authentication")
        connector = Connector(socket)
        with patch("client.device.integration.connect_websocket", connector):
            self.assertEqual((await self.app.start_messaging()).status, LifecycleStatus.DEVICE_AUTHENTICATION_FAILED)
            self.assertEqual((await self.safety()).state, SafetyState.AUTH_FAILED)
            with self.assertRaises(SafetyBlocked):
                await self.app.start_messaging()
            self.assertEqual(len(connector.calls), 1)
            self.assertEqual((await self.safety()).state, SafetyState.AUTH_FAILED)
            self.assertEqual((await self.safety(probe=True)).state, SafetyState.READY)

    async def test_grant_loss_retires_runtime_and_cannot_expose_cached_plaintext(self):
        await self.ready()
        socket = await self.connected()
        run = self.app._messaging._run
        message_id = str(uuid4())
        run.plaintext[message_id] = SimpleNamespace(plaintext=b"old runtime plaintext")
        self.app._device_integrations.key_access.clear()
        self.assertFalse(run.accepts(self.context))
        update = (await self.app.chat_updates()).value
        self.assertEqual(update.safety.state, SafetyState.LOCKED)
        self.assertIsNone(update.view.runtime_id)
        self.assertTrue(socket.closed.is_set())
        self.assertEqual(run.plaintext, {})
        self.assertIsNone((await self.app.local_content(message_id)).value.plaintext)

    async def test_cleanup_failure_prevents_replacement_until_explicit_stop_succeeds(self):
        await self.ready()
        await self.app._device_integrations.prepare(self.context)
        with patch.object(TrustResolver, "invalidate", side_effect=RuntimeError("private detail")):
            with self.assertRaises(DeviceCleanupError):
                await self.app.stop_messaging()
            view = await self.safety()
            self.assertEqual(view.state, SafetyState.CLOSE_FAILED)
            self.assertTrue(view.can_stop)
            self.assertFalse(view.can_connect or view.can_initialize)
            with self.assertRaises(SafetyBlocked):
                await self.app.start_messaging()
        await self.app.stop_messaging()
        self.assertTrue((await self.safety()).can_connect)

    async def test_late_security_probe_cannot_stop_or_publish_into_another_login(self):
        await self.ready()
        delayed = DelayedResponse()
        original = self.app._device_keys.view
        async def late(*args, **kwargs):
            await delayed.wait()
            return await original(*args, **kwargs)
        with patch.object(self.app._device_keys, "view", late):
            pending = asyncio.create_task(self.app.client_safety(origin=self.context, probe=True))
            await asyncio.wait_for(delayed.started.wait(), 5)
            replacement = await self.app.login(SERVER, "bob", "other-password")
            delayed.release.set()
            with self.assertRaises(StaleOperationError):
                await pending
        self.assertEqual(self.app._auth.current_session.context.stamp, replacement.context)
        self.assertNotEqual(replacement.context.scope, self.context.scope)

    async def test_pending_and_completed_local_revocation_disable_all_traffic(self):
        await self.ready()
        with patch.object(SecureDeviceProvider, "revoke", side_effect=DeviceError("private detail")):
            result = await self.app.revoke_local_device(DEVICE, confirmed=True, origin=self.context)
        self.context = result.context
        current = await self.safety()
        self.assertEqual(current.state, SafetyState.REVOCATION_PENDING)
        self.assertFalse(current.can_connect or current.can_initialize or current.can_backup)
        result = await self.app.revoke_local_device(DEVICE, confirmed=True, secret=SECRET, origin=self.context)
        self.context = result.context
        self.assertEqual((await self.safety()).state, SafetyState.REVOKED)

    async def test_key_change_discovered_by_handshake_also_retires_runtime_and_blocks_replay(self):
        await self.ready()
        await self.app.initialize_trust(origin=self.context)
        inspection = (await self.app.inspect_device_trust("bob", self.rest.peer.device_id, origin=self.context)).value
        await self.app.approve_device_trust(inspection.ticket, self.rest.evidence, confirmed=True, origin=self.context)
        socket = await self.connected()
        await self.app.prepare_peer("bob", self.rest.peer.device_id)
        self.rest.peer, _ = peer(device_id=self.rest.peer.device_id)
        with self.assertRaises((StaleOperationError, HandshakeError)):
            await self.app.prepare_peer("bob", self.rest.peer.device_id)
        await self.app._messaging.drain_retired()
        await self.app._device_integrations.drain()
        self.assertTrue(socket.closed.is_set())
        self.assertIsNone(self.app._messaging.view.runtime_id)
        self.assertIsNone(self.app._device_integrations._bundle)
        policy = self.app._revocation_policy
        await policy.refresh(self.context.scope)
        self.assertFalse(policy.allowed(self.context, self.rest.peer.user_id, self.rest.peer.device_id, replay=True))
