import asyncio
import base64
import json
import tempfile
import threading
import unittest
from contextlib import closing
from dataclasses import FrozenInstanceError, asdict
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from client.application.auth import AuthenticationRequired, AuthService, AuthState, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.directory import (
    DeviceAvailability,
    DirectoryProtocolError,
    DirectoryService,
    KeyTrust,
    PeerDeviceStatus,
    PeerStatus,
)
from client.storage import LocalDatabase, MessageRepository
from client.storage.conversations import ConversationRepository
from client.storage.queries import MessageQueries
from client.transport.http_client import HttpClient, HttpResponseError, HttpTransportError
from tests.client.test_auth import DelayedResponse, FakeRestClient, default_handler, settings
from tests.client.test_http_client import FakeOpener, FakeResponse
from tests.client.test_messages import ALICE, BOB, CAROL, message_out
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER


def public_device(device_id=PEER_DEVICE, user_id=BOB, **overrides):
    value = {
        "id": device_id, "user_id": user_id, "name": "test-device",
        "x25519_public_key": base64.b64encode(bytes(range(32))).decode(),
        "ed25519_public_key": base64.b64encode(bytes(reversed(range(32)))).decode(),
    }
    value.update(overrides)
    return value


class DirectoryTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-directory-")
        self.addCleanup(temporary.cleanup)
        self.database = LocalDatabase(Path(temporary.name) / "client.sqlite3")
        self.active_devices = [public_device()]
        self.own_devices = [public_device(DEVICE, ALICE, status="active")]
        self.client = FakeRestClient(self.handler)
        self.auth = AuthService(settings(), client_factory=lambda config: self.client)
        self.directory = DirectoryService(self.auth, self.database)

    async def handler(self, method, path, kwargs):
        if path == "/users/carol":
            return {"id": CAROL, "username": "carol"}
        if path == "/users/missing":
            raise HttpResponseError(404, "user not found", ())
        if path == "/devices":
            return self.own_devices
        if path.startswith("/devices/"):
            return public_device()
        if path.endswith("/devices"):
            return self.active_devices
        return await default_handler(method, path, kwargs)

    async def asyncSetUp(self):
        self.loop_errors = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, context: self.loop_errors.append(context))
        await self.auth.login("alice", "password")
        self.client.calls.clear()

    async def asyncTearDown(self):
        self.auth.logout()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(self.loop_errors, [])

    async def test_peer_lookup_uses_bearer_and_returns_unverified_active_candidates(self):
        result = await self.directory.find_peer("bob")
        self.assertEqual(result.value.status, PeerStatus.CANDIDATES_AVAILABLE)
        self.assertEqual(result.value.user.id, BOB)
        device = result.value.devices[0]
        self.assertEqual((device.device_id, device.user_id), (PEER_DEVICE, BOB))
        self.assertEqual(device.availability, DeviceAvailability.ACTIVE)
        self.assertEqual(device.trust, KeyTrust.UNVERIFIED)
        self.assertEqual(device.x25519_public_key, self.active_devices[0]["x25519_public_key"])
        self.assertEqual([path for _, path, _ in self.client.calls], ["/users/bob", "/users/bob/devices"])
        self.assertTrue(all(kwargs["token"] == "private-token-alice" for _, _, kwargs in self.client.calls))
        self.assertTrue(self.auth.accepts(result.context))
        self.assertNotIn("access_token", asdict(result.context))
        self.assertFalse(self.database.path.exists())
        with self.assertRaises(FrozenInstanceError):
            device.name = "changed"
        with self.assertRaises((AttributeError, TypeError)):
            device.trust = "verified"
        self.assertNotIn(device.x25519_public_key, repr(device))

    async def test_missing_user_has_an_explicit_result_and_no_device_request(self):
        result = await self.directory.find_peer("missing")
        self.assertEqual(result.value.status, PeerStatus.USER_NOT_FOUND)
        self.assertIsNone(result.value.user)
        self.assertEqual(result.value.devices, ())
        self.assertEqual(len(self.client.calls), 1)
        self.assertFalse(self.database.path.exists())

    async def test_no_active_devices_is_distinct_from_missing_user(self):
        self.active_devices = []
        result = await self.directory.find_peer("bob")
        self.assertEqual(result.value.status, PeerStatus.NO_ACTIVE_DEVICES)
        self.assertEqual(result.value.user.username, "bob")
        self.assertEqual(result.value.devices, ())

    async def test_user_disappearing_between_endpoints_is_not_reported_as_no_devices(self):
        async def respond(method, path, kwargs):
            if path == "/users/bob/devices":
                raise HttpResponseError(404, "user not found", ())
            return await self.handler(method, path, kwargs)

        self.client.handler = respond
        result = await self.directory.find_peer("bob")
        self.assertEqual(result.value.status, PeerStatus.USER_NOT_FOUND)

    async def test_own_device_list_retains_explicit_revoked_status_without_trusting_keys(self):
        self.own_devices.append(public_device(PEER_DEVICE, ALICE, status="revoked", revoked_at="2026-12-16T00:00:00Z"))
        result = await self.directory.list_own_devices()
        self.assertEqual([device.availability for device in result.value], [DeviceAvailability.ACTIVE, DeviceAvailability.REVOKED])
        self.assertTrue(all(device.trust == KeyTrust.UNVERIFIED for device in result.value))
        self.assertFalse(self.database.path.exists())

    async def test_empty_own_device_list_is_valid(self):
        self.own_devices = []
        self.assertEqual((await self.directory.list_own_devices()).value, ())

    async def test_public_key_lookup_does_not_infer_active_or_verified_status(self):
        result = await self.directory.get_device(PEER_DEVICE.upper(), expected_user_id=BOB.upper())
        self.assertEqual(result.value.device_id, PEER_DEVICE)
        self.assertEqual(result.value.availability, DeviceAvailability.UNKNOWN)
        self.assertEqual(result.value.trust, KeyTrust.UNVERIFIED)
        self.assertEqual(self.client.calls[0][1], "/devices/" + PEER_DEVICE)

    async def test_missing_device_returns_none(self):
        async def missing(method, path, kwargs):
            raise HttpResponseError(404, "device not found", ())

        self.client.handler = missing
        self.assertIsNone((await self.directory.get_device(PEER_DEVICE)).value)

    async def test_peer_device_check_refreshes_membership_and_does_not_fall_back_to_old_keys(self):
        first = await self.directory.check_peer_device("bob", PEER_DEVICE)
        self.assertEqual(first.value.status, PeerDeviceStatus.CANDIDATE_AVAILABLE)
        self.active_devices = []
        second = await self.directory.check_peer_device("bob", PEER_DEVICE)
        self.assertEqual(second.value.status, PeerDeviceStatus.NOT_ACTIVE)
        self.assertIsNone(second.value.candidate)
        # Historical public keys can still exist; they do not restore active membership.
        historical = await self.directory.get_device(PEER_DEVICE)
        self.assertEqual(historical.value.availability, DeviceAvailability.UNKNOWN)
        missing = await self.directory.check_peer_device("missing", PEER_DEVICE)
        self.assertEqual(missing.value.status, PeerDeviceStatus.USER_NOT_FOUND)

    async def test_peer_device_check_rejects_a_device_absent_from_a_nonempty_list(self):
        result = await self.directory.check_peer_device("bob", DEVICE)
        self.assertEqual(result.value.status, PeerDeviceStatus.NOT_ACTIVE)
        self.assertIsNone(result.value.candidate)

    async def test_user_response_must_match_the_requested_username_and_valid_id(self):
        for payload in ([], {}, {"id": "private-invalid-id", "username": "bob"}, {"id": BOB, "username": "carol"}):
            with self.subTest(payload=payload):
                async def respond(method, path, kwargs):
                    return payload

                self.client.handler = respond
                with self.assertRaises(DirectoryProtocolError) as caught:
                    await self.directory.find_peer("bob")
                self.assertNotIn("private", str(caught.exception))
        self.assertFalse(self.database.path.exists())

    async def test_malformed_or_wrong_owner_active_device_lists_are_rejected_whole(self):
        cases = (None, {}, [None], [public_device(user_id=CAROL)],
                 [public_device(status="revoked")], [public_device(id="private-invalid-id")],
                 [public_device(x25519_public_key=None)], [public_device(), public_device()])
        for devices in cases:
            with self.subTest(devices_type=type(devices).__name__):
                self.active_devices = devices
                with self.assertRaises(DirectoryProtocolError):
                    await self.directory.find_peer("bob")

    async def test_own_device_status_and_owner_are_validated(self):
        for device in (public_device(DEVICE, BOB, status="active"), public_device(DEVICE, ALICE),
                       public_device(DEVICE, ALICE, status="private-invalid-status")):
            with self.subTest(device=device):
                self.own_devices = [device]
                with self.assertRaises(DirectoryProtocolError):
                    await self.directory.list_own_devices()

    async def test_single_device_response_must_match_id_and_optional_owner(self):
        with self.assertRaises(DirectoryProtocolError):
            await self.directory.get_device(DEVICE)
        with self.assertRaises(DirectoryProtocolError):
            await self.directory.get_device(PEER_DEVICE, expected_user_id=CAROL)

    async def test_invalid_local_inputs_do_not_reach_http(self):
        for username in (None, "", "x" * 65, "\ud800"):
            with self.subTest(username_type=type(username).__name__), self.assertRaises(ApplicationContractError):
                await self.directory.find_peer(username)
        for identifier in ("private-invalid-id", None, True):
            with self.subTest(identifier=identifier), self.assertRaises(ApplicationContractError):
                await self.directory.get_device(identifier)
        with self.assertRaises(ApplicationContractError):
            await self.directory.get_device(DEVICE, expected_user_id="private-invalid-owner")
        self.assertEqual(self.client.calls, [])

    async def test_unauthenticated_queries_do_not_reach_http(self):
        self.auth.logout()
        for operation in (lambda: self.directory.find_peer("bob"), self.directory.list_own_devices,
                          lambda: self.directory.get_device(PEER_DEVICE)):
            with self.assertRaises(AuthenticationRequired):
                await operation()
        self.assertEqual(self.client.calls, [])

    async def test_401_still_requires_reauthentication_and_other_failures_are_not_not_found(self):
        async def expired(method, path, kwargs):
            raise HttpResponseError(401, "expired", ())

        self.client.handler = expired
        with self.assertRaises(AuthenticationRequired):
            await self.directory.find_peer("bob")
        self.assertEqual(self.auth.state, AuthState.REAUTH_REQUIRED)
        self.client.handler = self.handler
        await self.auth.login("alice", "password")
        for error in (HttpResponseError(403, "forbidden", ()), HttpResponseError(503, "unavailable", ()), HttpTransportError("timeout")):
            with self.subTest(error=type(error).__name__):
                async def reject(method, path, kwargs):
                    raise error

                self.client.handler = reject
                with self.assertRaises(type(error)):
                    await self.directory.find_peer("bob")
        self.assertEqual(self.auth.state, AuthState.SIGNED_IN)

    async def test_late_first_response_cannot_start_device_lookup_for_a_new_account(self):
        delayed = DelayedResponse()

        async def respond(method, path, kwargs):
            if path == "/users/bob":
                return await delayed.wait({"id": BOB, "username": "bob"})
            return await self.handler(method, path, kwargs)

        self.client.handler = respond
        task = asyncio.create_task(self.directory.find_peer("bob"))
        try:
            await asyncio.wait_for(delayed.started.wait(), 2)
            current = await self.auth.login("carol", "password")
            await asyncio.wait_for(delayed.cancelled.wait(), 2)
        finally:
            delayed.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertIs(self.auth.current_session, current)
        self.assertFalse(any(path == "/users/bob/devices" for _, path, _ in self.client.calls))
        self.assertFalse(self.database.path.exists())

    async def test_late_active_device_response_cannot_open_history_in_a_new_login(self):
        delayed = DelayedResponse()

        async def respond(method, path, kwargs):
            if path == "/users/bob/devices":
                return await delayed.wait([public_device()])
            return await self.handler(method, path, kwargs)

        self.client.handler = respond
        task = asyncio.create_task(self.directory.find_peer("bob"))
        try:
            await asyncio.wait_for(delayed.started.wait(), 2)
            await self.auth.login("carol", "password")
        finally:
            delayed.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertFalse(self.database.path.exists())

    async def test_open_conversation_creates_local_metadata_and_is_idempotent(self):
        peer = await self.directory.find_peer("bob")
        first = await self.directory.open_conversation(peer)
        second = await self.directory.open_conversation(peer)
        self.assertEqual(first.value, second.value)
        self.assertEqual(first.context, peer.context)
        summaries = MessageQueries(self.database, peer.context.scope).list_conversations()
        self.assertEqual(len(summaries), 1)
        self.assertEqual((summaries[0].peer_id, summaries[0].peer_username, summaries[0].message_count), (BOB, "bob", 0))
        self.assertIsNone(summaries[0].last_message)
        with closing(self.database.connect()) as connection:
            for table in ("envelopes", "message_states", "outbox", "local_devices"):
                self.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)
            row = connection.execute("SELECT account_id, username FROM accounts").fetchone()
            self.assertEqual(tuple(row), (ALICE, "alice"))

    async def test_no_active_device_still_allows_local_history_without_creating_a_session(self):
        self.active_devices = []
        peer = await self.directory.find_peer("bob")
        result = await self.directory.open_conversation(peer)
        self.assertEqual(result.value.peer_id, BOB)
        self.assertIsNone(self.auth.current_session.context.device_id)

    async def test_missing_or_stale_peer_cannot_create_a_database(self):
        missing = await self.directory.find_peer("missing")
        with self.assertRaises(ApplicationContractError):
            await self.directory.open_conversation(missing)
        peer = await self.directory.find_peer("bob")
        await self.auth.login("carol", "password")
        with self.assertRaises(StaleOperationError):
            await self.directory.open_conversation(peer)
        self.assertFalse(self.database.path.exists())

    async def test_conversation_creation_during_account_switch_remains_in_old_scope(self):
        peer = await self.directory.find_peer("bob")
        started, finished = asyncio.Event(), threading.Event()
        release = threading.Event()
        loop = asyncio.get_running_loop()
        original = ConversationRepository.open_conversation

        def slow_open(repository, peer_id, peer_username):
            loop.call_soon_threadsafe(started.set)
            try:
                if not release.wait(5):
                    raise TimeoutError("Test did not release local write")
                return original(repository, peer_id, peer_username)
            finally:
                finished.set()

        with patch.object(ConversationRepository, "open_conversation", slow_open):
            task = asyncio.create_task(self.directory.open_conversation(peer))
            try:
                await asyncio.wait_for(started.wait(), 3)
                current = await self.auth.login("carol", "password")
                self.assertNotEqual(current.context.scope, peer.context.scope)
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
                self.assertTrue(await asyncio.to_thread(finished.wait, 3))
        self.assertEqual(len(MessageQueries(self.database, peer.context.scope).list_conversations()), 1)
        self.assertEqual(MessageQueries(self.database, current.context.scope).list_conversations(), ())

    async def test_real_http_adapter_uses_existing_routes_and_encoded_username(self):
        username = "測試 ?%"

        def respond(request):
            path = urlsplit(request.full_url).path
            if path.endswith("/login"):
                payload = {"access_token": "opaque-token", "token_type": "bearer"}
            elif path.endswith("/devices"):
                self.assertEqual(path, "/api/users/%E6%B8%AC%E8%A9%A6%20%3F%25/devices")
                payload = [public_device()]
            else:
                payload = {"id": ALICE, "username": "alice"} if path.endswith("/alice") else {"id": BOB, "username": username}
            if not path.endswith("/login"):
                self.assertEqual(request.get_header("Authorization"), "Bearer opaque-token")
            return FakeResponse(body=json.dumps(payload).encode())

        opener = FakeOpener(respond)
        auth = AuthService(settings(), client_factory=lambda config: HttpClient(config, opener=opener))
        await auth.login("alice", "password")
        directory = DirectoryService(auth, self.database)
        result = await directory.find_peer(username)
        self.assertEqual(result.value.user.username, username)
        self.assertEqual(result.value.devices[0].trust, KeyTrust.UNVERIFIED)
        self.assertFalse(self.database.path.exists())

    async def test_opening_existing_history_preserves_every_envelope_and_message_state(self):
        scope = self.auth.current_session.context.scope
        repository = MessageRepository(self.database, scope)
        repository.save_account("alice")
        repository.save_message(message_out())
        with closing(self.database.connect()) as connection:
            with connection:
                connection.execute("UPDATE message_states SET is_read = 1")
            old_envelopes = [tuple(row) for row in connection.execute("SELECT * FROM envelopes")]
            old_states = [tuple(row) for row in connection.execute("SELECT * FROM message_states")]
        await self.directory.open_conversation(await self.directory.find_peer("bob"))
        with closing(self.database.connect()) as connection:
            self.assertEqual([tuple(row) for row in connection.execute("SELECT * FROM envelopes")], old_envelopes)
            self.assertEqual([tuple(row) for row in connection.execute("SELECT * FROM message_states")], old_states)
        self.assertEqual(MessageQueries(self.database, scope).list_conversations()[0].peer_username, "bob")


if __name__ == "__main__":
    unittest.main()
