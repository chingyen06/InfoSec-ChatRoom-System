import asyncio
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from contextlib import closing
from dataclasses import asdict
from unittest.mock import patch

from client.application.auth import AuthenticationRequired, StaleOperationError
from client.application.device_initialization import DeviceInitStatus
from client.application.device_keys import DeviceKeyStatus
from client.device.secure import LockedKeys, SecureDeviceProvider
from client.storage.device_keys import DeviceKeyRepository
from tests.client.device_key_fixtures import SECRET, device_key_application
from tests.client.test_schema_v2 import DEVICE, SERVER


class DeviceKeyTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="m226-keys-")
        self.addCleanup(self.temp.cleanup)
        self.app, self.access, self.rest = device_key_application(self.temp.name)
        self.login = await self.app.login(SERVER, "alice", "login-password")
        self.scope = self.login.context.scope

    async def asyncTearDown(self):
        await self.app.logout()

    async def create(self):
        return await self.app.create_device_keys("Alice device", SECRET)

    async def initialized(self):
        await self.create()
        result = await self.app.initialize_device()
        self.assertEqual(result.value.status, DeviceInitStatus.READY)
        return result

    async def test_explicit_creation_then_existing_registration_flow_and_safe_dto(self):
        self.assertEqual((await self.app.device_key_view()).value.status, DeviceKeyStatus.LOCKED)
        missing = (await self.app.unlock_device_keys(SECRET)).value
        self.assertTrue(missing.can_create)
        self.assertEqual(self.rest.registrations, 0)
        created = await self.create()
        self.assertEqual(created.value.status, DeviceKeyStatus.CREATED)
        self.assertIsNone(created.context.device_id)
        self.assertEqual(self.rest.registrations, 0)
        self.assertNotIn("secret", json.dumps(asdict(created.value)))
        self.assertNotIn(SECRET.decode(), repr(created))
        self.assertNotIn("key_ref", json.dumps(asdict(created.value)))
        initialized = await self.app.initialize_device()
        self.assertEqual((initialized.value.status, initialized.context.device_id), (DeviceInitStatus.READY, DEVICE))
        self.assertEqual(self.rest.registrations, 1)
        self.assertEqual((await self.app.own_devices()).value[0].device_id, DEVICE)
        self.assertEqual((await self.app.device_key_view()).value.device_id, DEVICE)

    async def test_lock_unbinds_and_wrong_secret_cannot_restore_grant(self):
        await self.initialized()
        locked = await self.app.lock_device_keys()
        self.assertIsNone(locked.context.device_id)
        self.assertFalse(self.access.is_unlocked(locked.context))
        failed = await self.app.unlock_device_keys(b"wrong-independent-secret")
        self.assertEqual(failed.value.status, DeviceKeyStatus.UNLOCK_FAILED)
        self.assertFalse(failed.value.unlocked)
        self.assertEqual((await self.app.initialize_device()).value.status, DeviceInitStatus.PROVIDER_FAILED)
        unlocked = await self.app.unlock_device_keys(SECRET)
        self.assertEqual(unlocked.value.status, DeviceKeyStatus.UNLOCKED)
        await self.app.initialize_device()
        self.assertEqual(self.rest.registrations, 1)

    async def test_existing_key_creation_does_not_replace_or_register(self):
        await self.create()
        before = {path.name: path.read_bytes() for path in self.access.root.rglob("keys.v1")}
        result = await self.create()
        self.assertEqual(result.value.status, DeviceKeyStatus.REPLACEMENT_BLOCKED)
        self.assertEqual(before, {path.name: path.read_bytes() for path in self.access.root.rglob("keys.v1")})
        self.assertEqual(self.rest.registrations, 0)

    async def test_lost_key_directory_and_creation_intent_survive_application_restart(self):
        await self.create()
        await self.app.logout()
        shutil.rmtree(self.access.root)
        self.app, self.access, self.rest = device_key_application(self.temp.name, self.rest)
        await self.app.login(SERVER, "alice", "login-password")
        result = await self.app.unlock_device_keys(SECRET)
        self.assertEqual(result.value.status, DeviceKeyStatus.REPLACEMENT_BLOCKED)
        self.assertEqual((await self.create()).value.status, DeviceKeyStatus.REPLACEMENT_BLOCKED)
        self.assertEqual(list(self.access.root.rglob("keys.v1")), [])
        self.assertEqual(self.rest.registrations, 0)

    async def test_corrupt_or_revoked_keys_never_trigger_replacement(self):
        await self.initialized()
        provider = self.access.provider_for(self.app._auth.current_session.context.stamp)
        identity = await provider.load_identity(self.scope)
        await provider.revoke(identity)
        result = await self.app.unlock_device_keys(SECRET)
        self.assertEqual(result.value.status, DeviceKeyStatus.REVOKED)
        self.assertEqual((await self.create()).value.status, DeviceKeyStatus.REPLACEMENT_BLOCKED)
        self.assertEqual(self.rest.registrations, 1)

    async def test_corrupt_file_is_reported_without_rewriting(self):
        await self.create()
        key_file, = self.access.root.rglob("keys.v1")
        key_file.write_bytes(b"damaged-container")
        result = await self.app.unlock_device_keys(SECRET)
        self.assertEqual(result.value.status, DeviceKeyStatus.CORRUPT)
        self.assertEqual(key_file.read_bytes(), b"damaged-container")
        self.assertEqual(self.rest.registrations, 0)

    async def test_logout_and_account_server_switch_drop_grants_and_old_origins(self):
        await self.initialized()
        origin = self.app._auth.current_session.context.stamp
        old_provider = self.access.provider_for(origin)
        await self.app.login(SERVER, "bob", "bob-login-password")
        self.assertFalse(self.access.is_unlocked(origin))
        with self.assertRaises(LockedKeys):
            await old_provider.load_identity(self.scope)
        with self.assertRaises(StaleOperationError):
            await self.app.unlock_device_keys(SECRET, origin=origin)
        bob = await self.app.unlock_device_keys(b"bob-unlock")
        self.assertEqual(bob.value.status, DeviceKeyStatus.MISSING)
        await self.app.login("https://another.test", "alice", "login-password")
        self.assertFalse(self.access.is_unlocked(bob.context))
        await self.app.logout()
        with self.assertRaises(AuthenticationRequired):
            await self.app.device_key_view()

    async def test_delayed_provider_cannot_take_new_login_secret(self):
        await self.initialized()
        origin = self.app._auth.current_session.context.stamp
        retired = self.access.provider_for(origin)
        await self.app.logout()
        await self.app.login(SERVER, "alice", "login-password")
        await self.app.unlock_device_keys(SECRET)
        with self.assertRaises(LockedKeys):
            await retired.load_identity(self.scope)

    async def test_cancelled_unlock_drains_worker_and_does_not_register(self):
        await self.create()
        started, release = threading.Event(), threading.Event()
        original = SecureDeviceProvider.load_identity

        async def delayed(provider, scope):
            started.set()
            await asyncio.to_thread(release.wait)
            return await original(provider, scope)

        with patch.object(SecureDeviceProvider, "load_identity", delayed):
            try:
                pending = asyncio.create_task(self.app.unlock_device_keys(SECRET))
                self.assertTrue(await asyncio.to_thread(started.wait, 5))
                pending.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await pending
                await asyncio.sleep(0)
                self.assertFalse(self.access.is_unlocked(self.app._auth.current_session.context.stamp))
            finally:
                release.set()
            await self.app._device_keys.drain()
        self.assertEqual(self.rest.registrations, 0)

    async def test_local_creation_marker_preserves_other_settings(self):
        from client.storage.messages import MessageRepository
        MessageRepository(self.app._database, self.scope).save_account("alice")
        with closing(self.app._database.connect()) as connection:
            with connection:
                connection.execute("UPDATE accounts SET settings_json=?", ('{"other":{"keep":true}}',))
        await self.create()
        with closing(self.app._database.connect()) as connection:
            value = json.loads(connection.execute("SELECT settings_json FROM accounts").fetchone()[0])
        self.assertEqual(value["other"], {"keep": True})
        self.assertTrue(DeviceKeyRepository(self.app._database, self.scope).read().creation_started)

    async def test_cancellation_while_preparing_unlock_also_clears_previous_grant(self):
        await self.initialized()
        origin = self.app._auth.current_session.context.stamp
        entered, release = asyncio.Event(), asyncio.Event()

        async def drain():
            entered.set()
            await release.wait()

        with patch.object(self.app._recent, "drain", drain):
            pending = asyncio.create_task(self.app.unlock_device_keys(SECRET))
            await asyncio.wait_for(entered.wait(), 5)
            pending.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await pending
            self.assertFalse(self.access.is_unlocked(origin))
            release.set()
        self.assertEqual(self.rest.registrations, 1)

    async def test_new_process_unlocks_same_identity_without_host_dependencies(self):
        await self.initialized()
        await self.app.logout()
        script = '''import asyncio,json,sys
from tests.client.device_key_fixtures import device_key_application
from tests.client.test_schema_v2 import SERVER
async def run():
    data=json.load(sys.stdin)
    app,access,rest=device_key_application(data["directory"])
    await app.login(SERVER,"alice","login-password")
    result=await app.unlock_device_keys(data["secret"].encode())
    print(json.dumps({"device":result.value.device_id,"status":result.value.status}))
    await app.logout()
asyncio.run(run())
'''
        data = json.dumps({"directory": self.temp.name, "secret": SECRET.decode()})
        process = await asyncio.to_thread(subprocess.run, [sys.executable, "-B", "-c", script], input=data,
                                          text=True, capture_output=True, timeout=30)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(json.loads(process.stdout), {"device": DEVICE, "status": "unlocked"})

    async def test_unconfigured_application_fails_closed(self):
        from client.application.browser import BrowserApplication
        app = BrowserApplication(self.app._settings, client_factory=lambda _: self.rest)
        await app.login(SERVER, "alice", "login-password")
        self.assertEqual((await app.device_key_view()).value.status, DeviceKeyStatus.NOT_CONFIGURED)
        await app.logout()
