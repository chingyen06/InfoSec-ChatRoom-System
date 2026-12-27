import asyncio
import base64
import tempfile
import threading
import unittest
from contextlib import closing
from dataclasses import asdict, replace
from pathlib import Path
from unittest.mock import patch

from client.application.auth import AuthenticationRequired, AuthService, AuthState, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.device_initialization import DeviceInitializationService, DeviceInitStatus
from client.application.directory import DirectoryProtocolError
from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial
from client.crypto.key_manager import generate_ed25519_keypair, generate_x25519_keypair, serialize_public_key
from client.domain.context import AccountScope
from client.storage import LocalDatabase, MessageStorageError
from client.storage.devices import DeviceRepository
from client.storage.messages import MessageRepository
from client.transport.http_client import HttpResponseError, HttpTransportError
from tests.client.test_auth import DelayedResponse, FakeRestClient, default_handler
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER
from client.config import ClientSettings


class MemoryProvider:
    """Provided fixture identity only; no filesystem/OS key-store implementation."""

    def __init__(self, scope, *, bound=True):
        self.x_private, x_public = generate_x25519_keypair()
        self.e_private, e_public = generate_ed25519_keypair()
        self.material = DeviceKeyMaterial(scope, "fixture-device",
                                          base64.b64encode(serialize_public_key(x_public)).decode(),
                                          base64.b64encode(serialize_public_key(e_public)).decode(),
                                          "fixture-store/x-reference", "fixture-store/e-reference")
        self.identity = self.bound(scope, DEVICE) if bound else None
        self.bind_calls = []
        self.fail_bind = False

    def bound(self, scope, device):
        return DeviceIdentity(scope, device, self.material.x25519_key_ref, self.material.ed25519_key_ref)

    async def load_identity(self, scope):
        return self.identity

    async def load_material(self, scope):
        return self.material

    async def bind_device(self, material, device):
        self.bind_calls.append(device)
        if self.fail_bind:
            raise RuntimeError("private-provider-error")
        self.identity = self.bound(material.scope, device)
        return self.identity


class DeviceInitializationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-device-init-")
        self.addCleanup(temporary.cleanup)
        self.database = LocalDatabase(Path(temporary.name) / "client.sqlite3")
        self.scope = AccountScope(SERVER, ALICE)
        self.provider = MemoryProvider(self.scope)
        self.devices = [self.remote(DEVICE)]
        self.posts = 0
        self.post_error = None
        self.client = FakeRestClient(self.handler)
        config = ClientSettings.from_env({}, rest_url=SERVER, data_dir=temporary.name)
        self.auth = AuthService(config, client_factory=lambda settings: self.client)
        self.service = DeviceInitializationService(self.auth, self.database, self.provider)

    async def asyncSetUp(self):
        self.loop_errors = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, error: self.loop_errors.append(error))
        self.session = await self.auth.login("alice", "password")
        self.client.calls.clear()

    async def asyncTearDown(self):
        self.auth.logout()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(self.loop_errors, [])

    def remote(self, device_id, **values):
        material = self.provider.material
        result = {"id": device_id, "user_id": ALICE, "name": "fixture-device", "status": "active",
                  "x25519_public_key": material.x25519_public_key, "ed25519_public_key": material.ed25519_public_key}
        result.update(values)
        return result

    async def handler(self, method, path, kwargs):
        if method == "GET" and path == "/devices":
            return list(self.devices)
        if method == "POST" and path == "/devices":
            self.posts += 1
            self.assertEqual(set(kwargs["json_body"]), {"name", "x25519_public_key", "ed25519_public_key"})
            if self.post_error is not None:
                raise self.post_error
            device = self.remote(PEER_DEVICE)
            self.devices.append(device)
            return device
        return await default_handler(method, path, kwargs)

    def records(self):
        with closing(self.database.connect()) as connection:
            return [dict(row) for row in connection.execute("SELECT * FROM local_devices ORDER BY account_id, device_id")]

    async def test_existing_identity_reuses_device_without_registration_and_keeps_login(self):
        first = await self.service.initialize()
        second = await self.service.initialize()
        self.assertEqual((first.value.status, second.value.status), (DeviceInitStatus.READY, DeviceInitStatus.READY))
        self.assertEqual(second.context.device_id, DEVICE)
        self.assertEqual(second.context.login_id, self.session.context.login_id)
        self.assertEqual(self.auth.current_session.context.access_token, self.session.context.access_token)
        self.assertEqual(self.posts, 0)
        self.assertEqual(self.provider.bind_calls, [])
        rows = self.records()
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["device_id"], rows[0]["is_current"], rows[0]["status"]), (DEVICE, 1, "active"))
        self.assertEqual(rows[0]["x25519_key_ref"], self.provider.material.x25519_key_ref)
        self.assertEqual(set(asdict(second.value)), {"status", "device_id", "name"})
        self.assertNotIn("reference", repr(second) + repr(second.value))

    async def test_switching_current_device_is_atomic_when_insert_fails(self):
        await self.service.initialize()
        before = self.records()
        with closing(self.database.connect()) as connection:
            connection.execute("CREATE TRIGGER reject_device BEFORE INSERT ON local_devices "
                               "BEGIN SELECT RAISE(ABORT, 'fixture failure'); END")
        material = self.provider.material
        with self.assertRaises(MessageStorageError):
            DeviceRepository(self.database, self.scope).save_current(
                PEER_DEVICE, material.name, material.x25519_public_key, material.ed25519_public_key,
                material.x25519_key_ref, material.ed25519_key_ref,
            )
        self.assertEqual(self.records(), before)

    async def test_current_device_and_revocation_are_scoped_by_account_and_server(self):
        await self.service.initialize()
        material = self.provider.material
        for scope in (AccountScope(SERVER, BOB), AccountScope("https://other.example.test", ALICE)):
            MessageRepository(self.database, scope).save_account("fixture")
            DeviceRepository(self.database, scope).save_current(
                DEVICE, material.name, material.x25519_public_key, material.ed25519_public_key,
                material.x25519_key_ref, material.ed25519_key_ref,
            )
        DeviceRepository(self.database, self.scope).save_current(
            PEER_DEVICE, material.name, material.x25519_public_key, material.ed25519_public_key,
            material.x25519_key_ref, material.ed25519_key_ref,
        )
        DeviceRepository(self.database, self.scope).clear_current(DEVICE, status="revoked")
        for row in self.records():
            if (row["server_url"], row["account_id"]) == (self.scope.server_url, ALICE):
                self.assertEqual(row["is_current"], 0)
                self.assertEqual(row["status"], "revoked" if row["device_id"] == DEVICE else "missing_keys")
            else:
                self.assertEqual((row["is_current"], row["status"]), (1, "active"))

    async def test_finishing_database_write_after_account_change_cannot_bind_new_login(self):
        started, finished, release = asyncio.Event(), asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        original = DeviceRepository.save_current

        def delayed(repository, *args):
            loop.call_soon_threadsafe(started.set)
            try:
                if not release.wait(3):
                    raise RuntimeError("fixture write was not released")
                original(repository, *args)
            finally:
                loop.call_soon_threadsafe(finished.set)

        with patch.object(DeviceRepository, "save_current", delayed):
            task = asyncio.create_task(self.service.initialize())
            try:
                await asyncio.wait_for(started.wait(), 2)
                await self.auth.login("bob", "password")
            finally:
                release.set()
            with self.assertRaises((asyncio.CancelledError, StaleOperationError)):
                await task
            await asyncio.wait_for(finished.wait(), 2)
        self.assertEqual(self.auth.current_session.user.username, "bob")
        self.assertIsNone(self.auth.current_session.context.device_id)
        self.assertIsNone(self.service.current_result)
        self.assertEqual({row["account_id"] for row in self.records()}, {ALICE})

    async def test_missing_formal_provider_is_not_ready_and_does_not_touch_network_or_database(self):
        service = DeviceInitializationService(self.auth, self.database)
        result = await service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.NOT_CONFIGURED)
        self.assertIsNone(result.context.device_id)
        self.assertEqual(self.client.calls, [])
        self.assertFalse(self.database.path.exists())

    async def test_missing_identity_and_missing_keys_are_distinct_and_never_generate_keys(self):
        self.provider.identity = None
        self.provider.material = None
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.IDENTITY_MISSING)
        self.provider.identity = DeviceIdentity(self.scope, DEVICE, "ref-x", "ref-e")
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.KEYS_UNAVAILABLE)
        self.assertEqual(self.client.calls, [])
        self.assertFalse(self.database.path.exists())

    async def test_provided_unbound_keys_register_once_then_provider_receives_server_id(self):
        self.provider.identity = None
        self.devices = []
        result = await self.service.initialize()
        self.assertEqual((result.value.status, result.context.device_id), (DeviceInitStatus.READY, PEER_DEVICE))
        self.assertEqual(self.posts, 1)
        self.assertEqual(self.provider.bind_calls, [PEER_DEVICE])
        await self.service.initialize()
        self.assertEqual(self.posts, 1)

    async def test_lost_local_binding_recovers_matching_server_record_without_post(self):
        self.provider.identity = None
        result = await self.service.initialize()
        self.assertEqual(result.context.device_id, DEVICE)
        self.assertEqual(self.provider.bind_calls, [DEVICE])
        self.assertEqual(self.posts, 0)

    async def test_known_but_missing_device_never_registers_a_replacement(self):
        self.devices = []
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.DEVICE_NOT_FOUND)
        self.assertEqual(self.posts, 0)
        self.assertIsNone(self.auth.current_session.context.device_id)

    async def test_revoked_device_is_unbound_and_never_replaced(self):
        await self.service.initialize()
        self.devices[0]["status"] = "revoked"
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.REVOKED)
        self.assertIsNone(result.context.device_id)
        self.assertEqual((self.records()[0]["status"], self.records()[0]["is_current"]), ("revoked", 0))
        self.assertEqual(self.posts, 0)

    async def test_known_revocation_is_not_undone_by_an_older_active_server_snapshot(self):
        await self.service.initialize()
        self.devices[0]["status"] = "revoked"
        await self.service.initialize()
        self.devices[0]["status"] = "active"
        self.client.calls.clear()
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.REVOKED)
        self.assertEqual(self.client.calls, [])

    async def test_mismatching_public_keys_do_not_overwrite_local_metadata(self):
        await self.service.initialize()
        original = self.records()[0]
        self.devices[0]["x25519_public_key"] = base64.b64encode(bytes(32)).decode()
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.KEY_MISMATCH)
        current = self.records()[0]
        self.assertEqual(current["x25519_public_key"], original["x25519_public_key"])
        self.assertEqual(current["is_current"], 0)
        self.assertEqual(self.posts, 0)

    async def test_existing_signing_key_with_different_exchange_key_is_not_registered(self):
        self.provider.identity = None
        self.devices[0]["x25519_public_key"] = base64.b64encode(bytes(32)).decode()
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.KEY_MISMATCH)
        self.assertEqual(self.posts, 0)

    async def test_foreign_provider_scope_or_references_are_rejected_before_http(self):
        self.provider.identity = replace(self.provider.identity, scope=AccountScope("https://other.example.test", ALICE))
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.PROVIDER_FAILED)
        self.provider.identity = DeviceIdentity(self.scope, DEVICE, "wrong-x-ref", "wrong-e-ref")
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.KEY_MISMATCH)
        self.assertEqual(self.client.calls, [])

    async def test_wrong_owner_or_malformed_registration_response_cannot_bind(self):
        self.provider.identity = None
        self.devices = []

        async def handler(method, path, kwargs):
            if method == "POST":
                return self.remote(PEER_DEVICE, user_id=BOB)
            return await self.handler(method, path, kwargs)

        self.client.handler = handler
        with self.assertRaises(DirectoryProtocolError):
            await self.service.initialize()
        self.assertEqual(self.provider.bind_calls, [])
        self.assertIsNone(self.auth.current_session.context.device_id)

    async def test_409_is_reconciled_by_get_without_repeating_registration(self):
        self.provider.identity = None
        self.devices = []

        async def handler(method, path, kwargs):
            if method == "POST":
                self.posts += 1
                self.devices.append(self.remote(PEER_DEVICE))
                raise HttpResponseError(409, "duplicate", ())
            return await self.handler(method, path, kwargs)

        self.client.handler = handler
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.READY)
        self.assertEqual(self.posts, 1)

    async def test_unresolved_409_is_explicit_and_does_not_repeat_post(self):
        self.provider.identity = None
        self.devices = []
        self.post_error = HttpResponseError(409, "private-detail", ())
        result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.REGISTRATION_CONFLICT)
        self.assertEqual(self.posts, 1)
        self.assertIsNone(result.context.device_id)

    async def test_unknown_post_outcome_is_found_on_next_attempt_before_any_new_post(self):
        self.provider.identity = None
        self.devices = []

        async def handler(method, path, kwargs):
            if method == "POST":
                self.posts += 1
                self.devices.append(self.remote(PEER_DEVICE))
                raise HttpTransportError("timeout")
            return await self.handler(method, path, kwargs)

        self.client.handler = handler
        first = await self.service.initialize()
        self.assertEqual(first.value.status, DeviceInitStatus.REGISTRATION_UNKNOWN)
        second = await self.service.initialize()
        self.assertEqual(second.value.status, DeviceInitStatus.READY)
        self.assertEqual(self.posts, 1)

    async def test_provider_binding_failure_retries_binding_without_another_post(self):
        self.provider.identity = None
        self.devices = []
        self.provider.fail_bind = True
        first = await self.service.initialize()
        self.assertEqual(first.value.status, DeviceInitStatus.PROVIDER_FAILED)
        self.provider.fail_bind = False
        second = await self.service.initialize()
        self.assertEqual(second.value.status, DeviceInitStatus.READY)
        self.assertEqual(self.posts, 1)

    async def test_database_failure_does_not_publish_ready_binding(self):
        with patch.object(DeviceRepository, "save_current", side_effect=MessageStorageError("fixture-failure")):
            result = await self.service.initialize()
        self.assertEqual(result.value.status, DeviceInitStatus.STORAGE_FAILED)
        self.assertIsNone(self.auth.current_session.context.device_id)
        self.assertEqual(self.posts, 0)

    async def test_401_requires_reauthentication_instead_of_becoming_a_ready_device(self):
        async def expired(method, path, kwargs):
            raise HttpResponseError(401, "expired", ())

        self.client.handler = expired
        with self.assertRaises(AuthenticationRequired):
            await self.service.initialize()
        self.assertEqual(self.auth.state, AuthState.REAUTH_REQUIRED)
        self.assertIsNone(self.service.current_result)

    async def test_late_provider_result_cannot_register_under_a_new_account(self):
        delayed = DelayedResponse()
        original = self.provider.load_material

        async def load(scope):
            return await delayed.wait(await original(scope))

        self.provider.load_material = load
        task = asyncio.create_task(self.service.initialize())
        try:
            await asyncio.wait_for(delayed.started.wait(), 1)
            await self.auth.login("bob", "password")
        finally:
            delayed.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertEqual(self.posts, 0)
        self.assertIsNone(self.service.current_result)
        self.assertFalse(self.database.path.exists())

    async def test_metadata_survives_database_reopen_without_persisting_private_keys(self):
        await self.service.initialize()
        from client.crypto.key_manager import serialize_private_key
        private_values = [serialize_private_key(self.provider.x_private), serialize_private_key(self.provider.e_private)]
        file_bytes = self.database.path.read_bytes()
        for private in private_values:
            self.assertNotIn(private, file_bytes)
            self.assertNotIn(base64.b64encode(private), file_bytes)
        other = DeviceInitializationService(self.auth, LocalDatabase(self.database.path), self.provider)
        self.assertEqual((await other.initialize()).value.status, DeviceInitStatus.READY)
        self.assertEqual(self.posts, 0)

    async def test_device_binding_round_trip_rejects_an_old_late_401(self):
        await self.service.initialize()
        old = self.auth.current_session.context
        delayed = DelayedResponse()

        async def operation(context):
            return await delayed.wait(error=HttpResponseError(401, "old-expiry", ()))

        task = asyncio.create_task(self.auth.run(operation))
        try:
            await asyncio.wait_for(delayed.started.wait(), 1)
            unbound = self.auth.bind_device(old.stamp, None)
            bound = self.auth.bind_device(unbound, DEVICE)
        finally:
            delayed.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertEqual(bound.login_id, old.login_id)
        self.assertEqual(self.auth.state, AuthState.SIGNED_IN)

    async def test_current_result_is_not_visible_to_a_later_login(self):
        result = await self.service.initialize()
        self.assertIs(self.service.current_result, result)
        await self.auth.login("bob", "password")
        self.assertIsNone(self.service.current_result)

    async def test_malformed_public_material_is_rejected_without_echoing_values(self):
        for value in ("private-key", "", "A" * 44, base64.b64encode(bytes(31)).decode()):
            with self.subTest(value=value), self.assertRaises(ApplicationContractError) as caught:
                replace(self.provider.material, x25519_public_key=value)
            self.assertNotIn("private", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
