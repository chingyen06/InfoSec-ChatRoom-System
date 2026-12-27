"""Use the application service unchanged with a fake REST boundary and isolated database."""

import tempfile
import unittest
from pathlib import Path
from uuid import uuid4

from client.application.auth import AuthService
from client.application.device_initialization import DeviceInitializationService, DeviceInitStatus
from client.application.directory import DirectoryProtocolError
from client.config import ClientSettings
from client.device.memory import MemoryDeviceProvider, MemoryDeviceStore
from client.storage import LocalDatabase
from client.transport.http_client import HttpResponseError, HttpTransportError
from tests.client.test_auth import FakeRestClient, SERVER, default_handler
from tests.client.test_messages import BOB


class RegistrationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=temporary.name)
        self.database = LocalDatabase(Path(temporary.name) / "test.sqlite3")
        self.devices = []
        self.methods = []
        self.post_error = None
        self.auth = AuthService(settings, client_factory=lambda config: FakeRestClient(self.handle))
        self.addCleanup(self.auth.logout)
        session = await self.auth.login("alice", "password")
        self.scope = session.context.scope
        self.store = MemoryDeviceStore()
        self.material = self.store.provision(self.scope, "test")
        self.provider = MemoryDeviceProvider(self.store)
        self.service = DeviceInitializationService(self.auth, self.database, self.provider)

    async def handle(self, method, path, kwargs):
        if path != "/devices":
            return await default_handler(method, path, kwargs)
        self.methods.append(method)
        if method == "GET":
            return list(self.devices)
        self.assertEqual(method, "POST")
        body = kwargs["json_body"]
        self.assertEqual(body, {
            "name": self.material.name,
            "x25519_public_key": self.material.x25519_public_key,
            "ed25519_public_key": self.material.ed25519_public_key,
        })
        device = dict(body, id=str(uuid4()), user_id=self.scope.account_id, status="active")
        self.devices.append(device)
        if self.post_error:
            raise self.post_error
        return device

    async def expect(self, status):
        result = await self.service.initialize()
        self.assertEqual(result.value.status, status)
        if status == DeviceInitStatus.READY:
            identity = await self.provider.load_identity(self.scope)
            self.assertEqual(identity.device_id, self.devices[0]["id"])
            self.assertEqual(result.context.device_id, identity.device_id)
            self.assertEqual(identity.x25519_key_ref, self.material.x25519_key_ref)
            self.assertEqual(identity.ed25519_key_ref, self.material.ed25519_key_ref)
        else:
            self.assertIsNone(result.context.device_id)

    async def test_registration_reuse_and_account_switch(self):
        await self.expect(DeviceInitStatus.READY)
        await self.expect(DeviceInitStatus.READY)
        await self.auth.login("bob", "password")
        await self.expect(DeviceInitStatus.IDENTITY_MISSING)
        self.assertEqual(self.methods, ["GET", "POST", "GET"])

    async def test_conflict_reconciled_by_get(self):
        self.post_error = HttpResponseError(409, "duplicate", ())
        await self.expect(DeviceInitStatus.READY)
        self.assertEqual(self.methods, ["GET", "POST", "GET"])

    async def test_unknown_outcome_reconciled_before_retry(self):
        self.post_error = HttpTransportError("timeout")
        await self.expect(DeviceInitStatus.REGISTRATION_UNKNOWN)
        self.assertIsNone(await self.provider.load_identity(self.scope))
        await self.expect(DeviceInitStatus.READY)
        self.assertEqual(self.methods, ["GET", "POST", "GET"])

    async def test_remote_revocation_then_active_does_not_restore_login_binding(self):
        await self.expect(DeviceInitStatus.READY)
        self.devices[0]["status"] = "revoked"
        await self.expect(DeviceInitStatus.REVOKED)
        self.devices[0]["status"] = "active"
        await self.expect(DeviceInitStatus.REVOKED)
        self.assertEqual(self.methods.count("POST"), 1)

    async def test_key_substitution_and_foreign_owner(self):
        await self.expect(DeviceInitStatus.READY)
        self.devices[0]["ed25519_public_key"] = self.material.x25519_public_key
        await self.expect(DeviceInitStatus.KEY_MISMATCH)
        self.devices[0].update(user_id=BOB, ed25519_public_key=self.material.ed25519_public_key)
        with self.assertRaises(DirectoryProtocolError):
            await self.service.initialize()
        self.assertIsNone(self.auth.current_session.context.device_id)
        self.assertEqual(self.methods.count("POST"), 1)

    async def test_local_revocation_blocks_directory_access(self):
        await self.expect(DeviceInitStatus.READY)
        self.store.revoke(await self.provider.load_identity(self.scope))
        await self.expect(DeviceInitStatus.PROVIDER_FAILED)
        self.assertEqual(self.methods, ["GET", "POST"])
