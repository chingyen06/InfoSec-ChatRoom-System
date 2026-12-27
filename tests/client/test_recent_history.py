import asyncio
import json
import tempfile
import threading
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from client.application.auth import AuthenticationRequired, AuthService, AuthState, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.recent_history import RecentHistoryProtocolError, RecentHistoryService
from client.config import ClientSettings
from client.domain.context import AccountScope
from client.domain.messages import MessageEnvelope
from client.storage.database import LocalDatabase
from client.storage.messages import MessageConflictError, MessageRepository, MessageStorageError
from client.storage.queries import MessageQueries
from client.transport.http_client import HttpResponseError, HttpTransportError
from tests.client.test_auth import DelayedResponse, FakeRestClient, default_handler
from tests.client.test_messages import ALICE, BOB, CAROL, message_out
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER, SESSION, OTHER_SESSION


def historical(number=1, **changes):
    payload = message_out(id=f"00000000-0000-4000-8000-{number:012x}", session_id=SESSION,
                          created_at=f"2026-12-16T00:{number // 60:02d}:{number % 60:02d}Z")
    payload.update(changes)
    return payload


class RecentHistoryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.loop_errors = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, error: self.loop_errors.append(error))
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-recent-history-")
        self.database = LocalDatabase(Path(self.temporary.name) / "history.sqlite3")
        self.scope = AccountScope(SERVER, ALICE)
        self.payload = [historical()]
        self.client = FakeRestClient(self.rest)
        settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.temporary.name)
        self.auth = AuthService(settings, client_factory=lambda config: self.client)
        await self.auth.login("alice", "fixture-password")
        self.client.calls.clear()
        self.service = RecentHistoryService(self.auth, self.database)

    async def rest(self, method, path, kwargs):
        if path == "/messages":
            return self.payload
        return await default_handler(method, path, kwargs)

    async def asyncTearDown(self):
        self.auth.logout()
        await self.service.close()
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.temporary.cleanup()
        self.assertEqual(self.loop_errors, [])

    def execute(self, statement):
        with closing(self.database.connect()) as connection:
            with connection:
                return connection.execute(statement).fetchall()

    async def test_existing_get_endpoint_receives_normalized_peer_device_session_filters(self):
        result = await self.service.refresh(BOB.upper(), device_id=PEER_DEVICE.upper(), session_id=SESSION.upper())
        method, path, kwargs = self.client.calls[-1]
        self.assertEqual((method, path), ("GET", "/messages"))
        self.assertEqual(kwargs["params"], {"peer_id": BOB, "device_id": PEER_DEVICE, "session_id": SESSION, "type": "message"})
        self.assertIn("token", kwargs)
        self.assertNotIn("token", repr(result) + repr(result.value))
        self.assertEqual((result.value.fetched, result.value.inserted, result.value.duplicates), (1, 1, 0))
        self.assertEqual(result.context.scope, self.scope)

    async def test_default_query_has_no_fabricated_cursor_limit_or_device(self):
        result = await self.service.refresh(BOB)
        self.assertEqual(self.client.calls[-1][2]["params"], {"peer_id": BOB, "type": "message"})
        self.assertEqual((result.value.maximum, result.value.is_complete_history), (100, False))

    async def test_all_100_records_and_empty_snapshot_remain_explicitly_partial_history(self):
        self.payload = [historical(number) for number in range(1, 101)]
        first = await self.service.refresh(BOB)
        self.assertEqual((first.value.fetched, first.value.inserted, first.value.is_complete_history), (100, 100, False))
        self.payload = []
        second = await self.service.refresh(BOB)
        self.assertEqual((second.value.fetched, second.value.inserted, second.value.is_complete_history), (0, 0, False))
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 100)

    async def test_identical_rows_in_response_and_later_fetch_are_deduplicated(self):
        self.payload = [historical(), historical()]
        first = await self.service.refresh(BOB)
        second = await self.service.refresh(BOB)
        self.assertEqual((first.value.inserted, first.value.duplicates), (1, 1))
        self.assertEqual((second.value.inserted, second.value.duplicates), (0, 2))
        self.assertEqual(self.execute("SELECT COUNT(*) FROM message_states")[0][0], 1)

    async def test_live_verification_read_and_processing_state_are_not_reset_by_history_merge(self):
        await self.service.refresh(BOB)
        self.execute("UPDATE message_states SET verification_state='verified', decryption_state='decrypted', is_read=1")
        await self.service.refresh(BOB)
        self.assertEqual(tuple(self.execute("SELECT verification_state,decryption_state,is_read FROM message_states")[0]),
                         ("verified", "decrypted", 1))
        self.execute("UPDATE message_states SET verification_state='pending', decryption_state='pending', last_error_code='receive_processing'")
        await self.service.refresh(BOB)
        self.assertEqual(self.execute("SELECT last_error_code FROM message_states")[0][0], "receive_processing")

    async def test_original_fields_legacy_null_session_and_unknown_extensions_are_preserved(self):
        self.payload[0]["session_id"] = None
        before = json.loads(json.dumps(self.payload[0]))
        await self.service.refresh(BOB)
        archived = MessageRepository(self.database, self.scope).get_message(before["id"])
        self.assertEqual(archived.to_message_out(), before)
        self.payload[0]["extensions"]["mutated"] = True
        self.assertNotIn("mutated", archived.to_message_out()["extensions"])
        state = self.execute("SELECT verification_state,decryption_state,is_read FROM message_states")[0]
        self.assertEqual(tuple(state), ("pending", "pending", 0))

    async def test_newest_and_live_rows_merge_under_existing_utc_keyset_sort(self):
        self.payload = [historical(3), historical(1), historical(2)]
        await self.service.refresh(BOB)
        rows = MessageQueries(self.database, self.scope).list_messages(BOB, limit=10).messages
        self.assertEqual([item.id for item in rows], [historical(i)["id"] for i in (3, 2, 1)])

    async def test_historical_handshakes_are_ignored_without_starting_or_archiving_a_session(self):
        self.payload = [historical(1, type="key_exchange"), historical(2)]
        result = await self.service.refresh(BOB)
        self.assertEqual((result.value.fetched, result.value.inserted, result.value.ignored_handshakes), (2, 1, 1))
        self.assertEqual(self.execute("SELECT type FROM envelopes")[0][0], "message")
        self.assertEqual(self.execute("SELECT COUNT(*) FROM outbox")[0][0], 0)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM sync_checkpoints")[0][0], 0)

    async def test_handshake_only_and_empty_responses_do_not_create_local_database(self):
        self.payload = [{"type": "key_exchange", "opaque_old_handshake": "not processed"}]
        result = await self.service.refresh(BOB)
        self.assertEqual(result.value.ignored_handshakes, 1)
        self.assertFalse(self.database.path.exists())

    async def test_bad_response_size_shape_or_message_is_rejected_before_any_database_write(self):
        for payload in ({"messages": []}, [historical(i) for i in range(1, 102)], [None],
                        [historical(1), {"type": "message", "private": "bad payload"}], [historical(1, type="undefined")]):
            self.payload = payload
            with self.assertRaises(RecentHistoryProtocolError) as caught:
                await self.service.refresh(BOB)
            self.assertNotIn("private", str(caught.exception))
            self.assertFalse(self.database.path.exists())

    async def test_foreign_conversation_or_ignored_device_session_filter_rejects_whole_snapshot(self):
        for row, kwargs in ((historical(1, recipient_id=CAROL), {}),
                            (historical(1, sender_id=BOB, recipient_id=CAROL), {}),
                            (historical(1), {"device_id": CAROL}), (historical(1), {"session_id": OTHER_SESSION})):
            self.payload = [row]
            with self.assertRaises(RecentHistoryProtocolError):
                await self.service.refresh(BOB, **kwargs)
            self.assertFalse(self.database.path.exists())

    async def test_invalid_query_identifiers_fail_before_http(self):
        for peer, kwargs in (("private bad peer", {}), (BOB, {"device_id": "private bad device"}),
                             (BOB, {"session_id": "00000000-0000-1000-8000-000000000001"}), (BOB, {"session_id": ""})):
            with self.assertRaises(ApplicationContractError) as caught:
                await self.service.refresh(peer, **kwargs)
            self.assertNotIn("private", str(caught.exception))
        self.assertEqual(self.client.calls, [])

    async def test_conflicting_id_rolls_back_all_new_messages_in_snapshot(self):
        await self.service.refresh(BOB)
        self.payload = [historical(2), historical(1, nonce="conflicting opaque nonce")]
        with self.assertRaises(MessageConflictError):
            await self.service.refresh(BOB)
        ids = [row[0] for row in self.execute("SELECT message_id FROM envelopes")]
        self.assertEqual(ids, [historical(1)["id"]])

    async def test_transaction_failure_mid_batch_rolls_back_new_rows_and_can_retry_same_snapshot(self):
        self.database.initialize()
        self.execute("CREATE TRIGGER reject_history BEFORE INSERT ON envelopes WHEN NEW.message_id='" + historical(2)["id"] +
                     "' BEGIN SELECT RAISE(ABORT,'fixture'); END")
        self.payload = [historical(1), historical(2)]
        with self.assertRaises(MessageStorageError):
            await self.service.refresh(BOB)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 0)
        self.execute("DROP TRIGGER reject_history")
        self.assertEqual((await self.service.refresh(BOB)).value.inserted, 2)

    async def test_http_401_requires_reauthentication_and_never_imports_payload(self):
        async def expired(method, path, kwargs):
            raise HttpResponseError(401, "private detail", ())
        self.client.handler = expired
        with self.assertRaises(AuthenticationRequired):
            await self.service.refresh(BOB)
        self.assertEqual(self.auth.state, AuthState.REAUTH_REQUIRED)
        self.assertFalse(self.database.path.exists())

    async def test_network_failure_does_not_claim_sync_or_modify_local_messages(self):
        async def offline(method, path, kwargs):
            raise HttpTransportError("timeout")
        self.client.handler = offline
        with self.assertRaises(HttpTransportError):
            await self.service.refresh(BOB)
        self.assertFalse(self.database.path.exists())

    async def test_late_http_response_after_account_switch_is_discarded_before_import(self):
        delayed = DelayedResponse()
        async def handler(method, path, kwargs):
            if path == "/messages":
                return await delayed.wait(self.payload)
            return await default_handler(method, path, kwargs)
        self.client.handler = handler
        task = asyncio.create_task(self.service.refresh(BOB))
        try:
            await asyncio.wait_for(delayed.started.wait(), 1)
            await self.auth.login("bob", "fixture-password")
        finally:
            delayed.release.set()
        with self.assertRaises((asyncio.CancelledError, StaleOperationError)):
            await task
        await asyncio.sleep(.01)
        self.assertFalse(self.database.path.exists())

    async def test_cancelled_old_scope_import_is_drained_without_writing_into_new_account(self):
        started, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        original = MessageRepository.import_messages_atomic
        def delayed(repository, messages):
            loop.call_soon_threadsafe(started.set)
            if not release.wait(3):
                raise RuntimeError("fixture not released")
            return original(repository, messages)
        with patch.object(MessageRepository, "import_messages_atomic", delayed):
            task = asyncio.create_task(self.service.refresh(BOB))
            try:
                await asyncio.wait_for(started.wait(), 1)
                await self.auth.login("bob", "fixture-password")
                draining = asyncio.create_task(self.service.drain())
                await asyncio.sleep(.01)
                self.assertFalse(draining.done())
            finally:
                release.set()
            with self.assertRaises((asyncio.CancelledError, StaleOperationError)):
                await task
            await asyncio.wait_for(draining, 1)
        self.assertEqual(self.execute("SELECT DISTINCT account_id FROM envelopes")[0][0], ALICE)
        self.assertIsNone(MessageRepository(self.database, AccountScope(SERVER, BOB)).get_message(historical(1)["id"]))
