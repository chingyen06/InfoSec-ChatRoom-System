import asyncio
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

from client.application.auth import StaleOperationError
from client.application.backups import BackupStatus
from client.application.context import ApplicationContractError
from client.config import ConfigurationError
from client.application.device_initialization import DeviceInitStatus
from client.application.formal import formal_application
from client.device.integration import DeviceIntegration
from client.device.secure import LockedKeys
from client.device.trust import TrustError
from client.device.trust_resolver import TrustResolver
from client.integrations.device_runtime import DeviceCleanupError, DeviceEndpointError
from tests.client.device_key_fixtures import DeviceRest, SECRET
from tests.client.test_schema_v2 import DEVICE, SERVER
from tests.device.test_trust import make_peer


class FormalApplicationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        from client.config import ClientSettings
        self.temp = tempfile.TemporaryDirectory(prefix="m223-formal-")
        self.addCleanup(self.temp.cleanup)
        self.rest = DeviceRest()
        self.settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.temp.name)
        self.app = formal_application(self.settings, server_id="configured-server", client_factory=lambda _: self.rest)
        self.services = self.app._device_integrations
        self.access = self.services.key_access

    async def asyncTearDown(self):
        await self.app.close()

    async def ready(self):
        await self.app.login(SERVER, "alice", "login-password")
        await self.app.create_device_keys("Alice", SECRET)
        initialized = await self.app.initialize_device()
        self.assertEqual(initialized.value.status, DeviceInitStatus.READY)
        await self.services.prepare(initialized.context)
        return initialized.context

    async def test_factory_wires_ports_without_creating_data_or_demo_providers(self):
        self.assertEqual(list(Path(self.temp.name).iterdir()), [])
        self.assertIs(self.app._messaging._identity, self.services.identity_provider)
        self.assertIs(self.app._messaging._security, self.services.security_provider)
        self.assertEqual(self.app._messaging._transport_factory, self.services.transport_factory)
        await self.app.login(SERVER, "alice", "login-password")
        self.assertEqual((await self.app.device_key_view()).value.status, "locked")
        self.assertIsNone(self.services._bundle)

    async def test_real_device_integration_is_deferred_and_never_initializes_trust(self):
        context = await self.ready()
        self.assertIsInstance(self.services._bundle.integration, DeviceIntegration)
        self.assertEqual((await self.services.load_identity(context.scope)).device_id, DEVICE)
        self.assertEqual(list(self.access.root.rglob("trust.v1")), [])
        peer, _ = make_peer()
        with self.assertRaises(TrustError):
            await self.services.confirm_key(context.scope, peer)
        self.assertEqual(list(self.access.root.rglob("trust.v1")), [])
        self.assertEqual((await self.app.backup_view()).value.status, BackupStatus.NOT_CONFIGURED)

    async def test_logout_retires_grant_adapter_and_trust_lease_before_new_login(self):
        context = await self.ready()
        store = await self.services.trust_store(context)
        await store.initialize()
        peer, evidence = make_peer()
        await store.approve(peer, evidence)
        self.assertIsNotNone(await self.services.confirm_key(context.scope, peer))
        bundle = self.services._bundle
        keys = bundle.integration.identity_provider
        identity = await keys.load_identity(context.scope)
        adapter = await self.services.create_adapter(identity, bundle.trust.resolve_key)
        with patch.object(adapter, "close", wraps=adapter.close) as close:
            await self.app.login(SERVER, "bob", "other-login-password")
            close.assert_called()
        self.assertIsNone(bundle.trust.resolve_key(context.scope, peer.user_id, peer.device_id))
        self.assertIsNone(self.services._bundle)
        self.assertFalse(self.access.is_unlocked(context))
        with self.assertRaises(LockedKeys):
            await keys.load_identity(context.scope)
        with self.assertRaises(TrustError):
            await store.lookup(peer.user_id, peer.device_id)

    async def test_unknown_endpoint_retires_old_login_before_rejecting_credentials(self):
        context = await self.ready()
        self.rest.calls.clear()
        with self.assertRaises(DeviceEndpointError):
            await self.app.login("https://unconfigured.test", "bob", "do-not-send")
        self.assertIsNone(self.app._auth.current_session)
        self.assertFalse(self.access.is_unlocked(context))
        self.assertEqual(self.rest.calls, [])

    async def test_normal_login_preserves_explicit_websocket_configuration(self):
        from client.config import ClientSettings
        await self.app.close()
        settings = ClientSettings.from_env({}, rest_url=SERVER, ws_url="wss://chat.example.test/custom-socket",
                                           data_dir=self.temp.name)
        self.app = formal_application(settings, server_id="configured", client_factory=lambda _: self.rest)
        await self.app.login(SERVER, "alice", "login-password")
        self.assertEqual(self.app._settings.ws_url, settings.ws_url)

    async def test_invalid_server_input_retires_previous_unlock_and_login(self):
        context = await self.ready()
        self.rest.calls.clear()
        with self.assertRaises(ConfigurationError):
            await self.app.login("https://user:private@example.test", "bob", "do-not-send")
        self.assertIsNone(self.app._auth.current_session)
        self.assertFalse(self.access.is_unlocked(context))
        self.assertIsNone(self.services._bundle)
        await self.services.drain()
        self.assertEqual(self.rest.calls, [])

    async def test_invalid_new_attempt_also_retires_an_older_pending_login(self):
        await self.ready()
        self.rest.calls.clear()
        entered, release = asyncio.Event(), asyncio.Event()

        async def delayed():
            entered.set()
            await release.wait()

        with patch.object(self.app._recent, "drain", delayed):
            pending = asyncio.create_task(self.app.login(SERVER, "bob", "old-attempt"))
            try:
                await asyncio.wait_for(entered.wait(), 5)
                with self.assertRaises(ConfigurationError):
                    await self.app.login("invalid-server", "alice", "new-attempt")
            finally:
                release.set()
            with self.assertRaises(StaleOperationError):
                await pending
        self.assertIsNone(self.app._auth.current_session)
        self.assertEqual(self.rest.calls, [])

    async def test_failed_cleanup_blocks_replacement_until_explicit_retry(self):
        context = await self.ready()
        with patch.object(TrustResolver, "invalidate", side_effect=RuntimeError("private-detail")):
            with self.assertRaises(DeviceCleanupError):
                await self.app.login(SERVER, "bob", "other-login-password")
            self.assertIsNone(self.app._auth.current_session)
            self.assertFalse(self.access.is_unlocked(context))
        await self.app.logout()
        login = await self.app.login(SERVER, "bob", "other-login-password")
        self.assertNotEqual(login.context.scope, context.scope)

    async def test_late_bundle_creation_cannot_publish_after_logout(self):
        await self.app.login(SERVER, "alice", "login-password")
        await self.app.create_device_keys("Alice", SECRET)
        initialized = await self.app.initialize_device()
        entered, release = threading.Event(), threading.Event()
        actual = DeviceIntegration

        def delayed(*args, **kwargs):
            entered.set()
            release.wait(10)
            return actual(*args, **kwargs)

        with patch("client.integrations.device_runtime.DeviceIntegration", delayed):
            pending = asyncio.create_task(self.services.prepare(initialized.context))
            try:
                self.assertTrue(await asyncio.to_thread(entered.wait, 5))
                logout = asyncio.create_task(self.app.logout())
                await asyncio.sleep(.02)
                self.assertFalse(logout.done())
            finally:
                release.set()
            with self.assertRaises(StaleOperationError):
                await pending
            await logout
        self.assertIsNone(self.services._bundle)
        self.assertFalse(self.services._pending)

    async def test_reunlock_replaces_provider_and_lost_trust_is_not_recreated(self):
        context = await self.ready()
        old_keys = self.services._bundle.integration.identity_provider
        store = await self.services.trust_store(context)
        await store.initialize()
        path, = self.access.root.rglob("trust.v1")
        path.unlink()
        await self.app.unlock_device_keys(SECRET)
        initialized = await self.app.initialize_device()
        await self.services.prepare(initialized.context)
        with self.assertRaises(LockedKeys):
            await old_keys.load_identity(context.scope)
        peer, _ = make_peer()
        with self.assertRaises(TrustError):
            await self.services.confirm_key(context.scope, peer)
        self.assertFalse(path.exists())

    async def test_terminal_close_is_idempotent_and_blocks_restart(self):
        context = await self.ready()
        await self.app.close()
        await self.app.close()
        self.assertFalse(self.access.is_unlocked(context))
        self.assertFalse(self.services._pending)
        with self.assertRaises(ApplicationContractError):
            await self.app.login(SERVER, "alice", "login-password")


class FormalConfigurationTests(unittest.TestCase):
    def run_ui(self, *args, env=None):
        return subprocess.run([sys.executable, "-B", "-m", "client.ui", *args],
                              env=env, text=True, capture_output=True, timeout=15)

    def test_configuration_check_needs_no_display_or_data_directory(self):
        with tempfile.TemporaryDirectory(prefix="m223-config-") as directory:
            data = Path(directory) / "not-created"
            env = dict(os.environ, DISPLAY="", CHAT_CLIENT_SERVER_ID="configured-server")
            result = self.run_ui("--check-config", "--data-dir", str(data), env=env)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(data.exists())

    def test_invalid_server_id_is_fixed_error_and_explicit_override_works(self):
        env = dict(os.environ, DISPLAY="", CHAT_CLIENT_SERVER_ID="private-secret\ninvalid")
        invalid = self.run_ui("--check-config", env=env)
        self.assertEqual(invalid.returncode, 2)
        self.assertNotIn("private-secret", invalid.stdout + invalid.stderr)
        self.assertEqual(self.run_ui("--check-config", "--server-id", "explicit", env=env).returncode, 0)

    def test_demo_ignores_formal_configuration_and_cannot_accept_server_id(self):
        env = dict(os.environ, CHAT_CLIENT_SERVER_ID="invalid\nsetting")
        self.assertEqual(self.run_ui("--demo", "--check-config", env=env).returncode, 0)
        self.assertEqual(self.run_ui("--demo", "--server-id", "forbidden").returncode, 2)
