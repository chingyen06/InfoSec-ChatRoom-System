import base64
import json
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from client.domain import AccountScope
from client.storage import LocalDatabase, MessageRepository, MessageStorageError
from client.storage.queries import MAX_PAGE_SIZE, MessageQueries, QueryValidationError
from tests.client.test_messages import ALICE, BOB, CAROL, message_out
from tests.client.test_schema_v2 import DEVICE, OTHER_SESSION, PEER_DEVICE, SERVER, SESSION


def identifier(number):
    return f"00000000-0000-4000-8000-{number:012x}"


def sample(number, **overrides):
    payload = message_out(
        id=identifier(number), session_id=SESSION, sequence=number + 1,
        created_at="2026-12-16T00:00:00.000000Z",
    )
    payload.update(overrides)
    return payload


def cursor_data(cursor):
    return json.loads(base64.urlsafe_b64decode(cursor))


def encoded_cursor(data):
    return base64.urlsafe_b64encode(json.dumps(data).encode()).decode()


class MessageQueryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.database = LocalDatabase(Path(temporary.name) / "client.sqlite3")
        self.scope = AccountScope(SERVER, ALICE)
        self.repository = MessageRepository(self.database, self.scope)
        self.repository.save_account("alice")
        self.queries = MessageQueries(self.database, self.scope)

    def save(self, *payloads):
        self.repository.import_messages_atomic(payloads)

    def traverse(self, *, limit=2, cursor=None, **filters):
        collected = []
        while True:
            page = self.queries.list_messages(BOB, limit=limit, cursor=cursor, **filters)
            collected.extend(message.id for message in page.messages)
            if not page.has_more:
                self.assertIsNone(page.next_cursor)
                return collected
            cursor = page.next_cursor

    def test_batch_ids_are_canonical_deduplicated_and_returned_in_requested_order(self):
        first, second = sample(10), sample(11)
        self.save(first, second)
        result = self.queries.get_messages_by_ids([second["id"].upper(), identifier(99), first["id"], second["id"]])
        self.assertEqual(list(result), [second["id"], first["id"]])
        self.assertEqual(result[first["id"]].to_message_out(), first)

    def test_batch_id_lookup_spans_multiple_sql_parameter_chunks(self):
        payloads = [sample(index) for index in range(503)]
        self.repository.import_messages_atomic(payloads)
        ids = [payload["id"] for payload in reversed(payloads)]
        result = self.queries.get_messages_by_ids(iter(ids))
        self.assertEqual(list(result), ids)
        self.assertEqual(len(result), 503)

    def test_empty_id_lookup_does_not_create_a_database(self):
        path = self.database.path.parent / "not-created" / "empty.sqlite3"
        self.assertEqual(MessageQueries(LocalDatabase(path), self.scope).get_messages_by_ids([]), {})
        self.assertFalse(path.exists())

    def test_all_reads_are_isolated_by_server_and_account_even_for_the_same_id(self):
        first = sample(1)
        self.save(first)
        for scope, name in ((AccountScope(SERVER, BOB), "bob"),
                            (AccountScope("https://other.example.test/api", ALICE), "alice")):
            repository = MessageRepository(self.database, scope)
            repository.save_account(name)
            repository.save_message(sample(1, ciphertext="another-scope"))
            repository.save_message(sample(99, ciphertext="another-scope-only"))
        self.assertEqual(list(self.queries.get_messages_by_ids([identifier(1), identifier(99)])), [identifier(1)])
        self.assertEqual(self.traverse(), [identifier(1)])
        conversations = self.queries.list_conversations()
        self.assertEqual(len(conversations), 1)
        self.assertEqual(conversations[0].message_count, 1)
        self.assertEqual(conversations[0].last_message.to_message_out(), first)

    def test_conversations_include_counts_latest_envelope_username_and_empty_entries(self):
        self.save(
            sample(1, created_at="2026-12-16T01:00:00Z"),
            sample(2, created_at="2026-12-16T10:00:00+08:00"),
            sample(3, recipient_id=CAROL, created_at="2026-12-16T03:00:00Z"),
        )
        with closing(self.database.connect()) as connection, connection:
            connection.execute("UPDATE conversations SET peer_username = 'bob' WHERE peer_id = ?", (BOB,))
            connection.execute(
                "INSERT INTO conversations (server_url, account_id, peer_id) VALUES (?, ?, ?)",
                (SERVER, ALICE, identifier(99)),
            )
        conversations = self.queries.list_conversations()
        self.assertEqual([item.peer_id for item in conversations], [CAROL, BOB, identifier(99)])
        self.assertEqual([item.message_count for item in conversations], [1, 2, 0])
        self.assertEqual(conversations[1].peer_username, "bob")
        self.assertEqual(conversations[1].last_message.id, identifier(2))
        self.assertIsNone(conversations[2].last_message)

    def test_same_timestamp_pages_are_stable_and_have_no_duplicate_or_missing_ids(self):
        self.save(*(sample(index) for index in range(1, 6)))
        first = self.queries.list_messages(BOB, limit=2)
        self.assertIsInstance(first.messages, tuple)
        self.assertEqual([item.id for item in first.messages], [identifier(5), identifier(4)])
        self.assertTrue(first.has_more)
        self.assertEqual(self.traverse(), [identifier(index) for index in (5, 4, 3, 2, 1)])

    def test_page_size_can_change_without_changing_query_binding(self):
        self.save(*(sample(index) for index in range(1, 6)))
        first = self.queries.list_messages(BOB, limit=1)
        second = self.queries.list_messages(BOB, limit=3, cursor=first.next_cursor)
        last = self.queries.list_messages(BOB, limit=2, cursor=second.next_cursor)
        combined = first.messages + second.messages + last.messages
        self.assertEqual([item.id for item in combined], [identifier(index) for index in (5, 4, 3, 2, 1)])
        self.assertFalse(last.has_more)

    def test_sorting_uses_utc_microseconds_not_timestamp_text_or_sequence(self):
        self.save(
            sample(1, created_at="2026-12-16T10:00:00+08:00", sequence=2**64 - 1),
            sample(2, created_at="2026-12-16T03:00:00Z", sequence=1),
            sample(3, created_at="9999-12-31T23:59:59.999998Z"),
            sample(4, created_at="9999-12-31T23:59:59.999999Z"),
            sample(5, created_at="1969-12-31T23:59:59.999999Z"),
        )
        self.assertEqual(self.traverse(limit=1), [identifier(index) for index in (4, 3, 2, 1, 5)])

    def test_new_and_backdated_inserts_are_excluded_until_a_fresh_traversal(self):
        self.save(*(sample(index) for index in (10, 20, 30, 40, 50)))
        first = self.queries.list_messages(BOB, limit=2)
        self.save(
            sample(60, created_at="2026-12-16T01:00:00Z"),
            sample(45), sample(35),
            sample(5, created_at="2026-12-15T23:00:00Z"),
        )
        original = [item.id for item in first.messages] + self.traverse(cursor=first.next_cursor)
        self.assertEqual(original, [identifier(index) for index in (50, 40, 30, 20, 10)])
        self.assertEqual(len(self.traverse()), 9)

    def test_cursor_survives_a_new_query_instance_on_the_same_database(self):
        self.save(sample(1), sample(2), sample(3))
        first = self.queries.list_messages(BOB, limit=1)
        reopened = MessageQueries(LocalDatabase(self.database.path), self.scope)
        next_page = reopened.list_messages(BOB, limit=2, cursor=first.next_cursor)
        self.assertEqual([item.id for item in next_page.messages], [identifier(2), identifier(1)])

    def test_peer_device_session_and_type_filters_work_together(self):
        self.save(
            sample(1),
            sample(2, sender_id=BOB, recipient_id=ALICE, sender_device_id=PEER_DEVICE, recipient_device_id=DEVICE),
            sample(3, session_id=OTHER_SESSION),
            sample(4, type="key_exchange", nonce=None),
            sample(5, recipient_id=CAROL),
            sample(6, sender_device_id=identifier(20), recipient_device_id=identifier(21)),
            sample(7, version=1, sender_device_id=None, recipient_device_id=None, session_id=None,
                   nonce=None, signature=None, sequence=None),
        )
        self.assertEqual(self.traverse(device_id=DEVICE.upper(), session_id=SESSION.upper(), message_type="message"),
                         [identifier(2), identifier(1)])
        self.assertEqual(self.traverse(message_type="key_exchange"), [identifier(4)])
        self.assertEqual(len(self.traverse()), 6)

    def test_cursor_rejects_other_scope_peer_or_filter(self):
        self.save(sample(1), sample(2), sample(3))
        cursor = self.queries.list_messages(BOB, limit=1).next_cursor
        for queries, peer, filters in (
            (MessageQueries(self.database, AccountScope(SERVER, BOB)), ALICE, {}),
            (MessageQueries(self.database, AccountScope("https://other.example.test/api", ALICE)), BOB, {}),
            (self.queries, CAROL, {}),
            (self.queries, BOB, {"device_id": DEVICE}),
            (self.queries, BOB, {"session_id": SESSION}),
            (self.queries, BOB, {"message_type": "message"}),
        ):
            with self.subTest(scope=queries.scope, peer=peer, filters=filters), self.assertRaises(QueryValidationError):
                queries.list_messages(peer, cursor=cursor, **filters)

    def test_empty_history_and_exact_page_boundary_have_no_next_cursor(self):
        empty = self.queries.list_messages(BOB)
        self.assertEqual(empty.messages, ())
        self.assertFalse(empty.has_more)
        self.save(sample(1), sample(2))
        exact = self.queries.list_messages(BOB, limit=2)
        self.assertEqual(len(exact.messages), 2)
        self.assertIsNone(exact.next_cursor)

    def test_invalid_query_values_are_rejected_without_echoing_them(self):
        for limit in (0, -1, MAX_PAGE_SIZE + 1, True, "2", None):
            with self.subTest(limit=limit), self.assertRaises(QueryValidationError):
                self.queries.list_messages(BOB, limit=limit)
        for filters in ({"device_id": "private-invalid-device"}, {"session_id": "private-invalid-session"},
                        {"message_type": True}, {"message_type": ""}):
            with self.subTest(filters=filters), self.assertRaises(QueryValidationError) as caught:
                self.queries.list_messages(BOB, **filters)
            self.assertNotIn("private", str(caught.exception))
        with self.assertRaises(QueryValidationError):
            self.queries.get_messages_by_ids("private-invalid-collection")
        with self.assertRaises(QueryValidationError):
            self.queries.get_messages_by_ids(None)
        with self.assertRaises(QueryValidationError):
            self.queries.get_messages_by_ids(["private-invalid-id"])

    def test_malformed_cursors_reject_bad_types_versions_fields_and_json(self):
        self.save(sample(1), sample(2))
        cursor = self.queries.list_messages(BOB, limit=1).next_cursor
        data = cursor_data(cursor)
        invalid = ["", "private-invalid-cursor", "*", "A" * 4097, 1,
                   base64.urlsafe_b64encode(b"\xff").decode()]
        for overrides in ({"v": True}, {"v": 99}, {"ceiling": True}, {"ceiling": -1},
                          {"time": 0.5}, {"time": float("nan")}, {"id": "private-invalid-id"},
                          {"query": "private-wrong-query"}, {"extra": "private-extra"}):
            invalid.append(encoded_cursor({**data, **overrides}))
        invalid.append(base64.urlsafe_b64encode(
            (json.dumps(data)[:-1] + ', "v": 1}').encode()
        ).decode())
        for value in invalid:
            with self.subTest(cursor=value), self.assertRaises(QueryValidationError) as caught:
                self.queries.list_messages(BOB, cursor=value)
            self.assertNotIn("private", str(caught.exception))

    def test_cursor_rejects_unknown_anchor_or_a_future_snapshot(self):
        self.save(sample(1), sample(2))
        data = cursor_data(self.queries.list_messages(BOB, limit=1).next_cursor)
        for overrides in ({"id": identifier(99)}, {"time": data["time"] + 1}, {"ceiling": 2**63 - 1}):
            with self.subTest(overrides=overrides), self.assertRaises(QueryValidationError):
                self.queries.list_messages(BOB, cursor=encoded_cursor({**data, **overrides}))

    def test_corrupt_raw_data_is_not_returned_by_any_read_path(self):
        self.save(sample(1))
        with closing(self.database.connect()) as connection, connection:
            connection.execute("UPDATE envelopes SET raw_json = 'private-invalid-json'")
        for query in (
            lambda: self.queries.get_messages_by_ids([identifier(1)]),
            lambda: self.queries.list_messages(BOB),
            self.queries.list_conversations,
        ):
            with self.assertRaises(MessageStorageError) as caught:
                query()
            self.assertNotIn("private", str(caught.exception))

    def test_inconsistent_sort_or_session_projection_is_rejected(self):
        self.save(sample(1))
        with closing(self.database.connect()) as connection, connection:
            connection.execute("UPDATE envelopes SET session_id = ?", (OTHER_SESSION,))
        with self.assertRaises(MessageStorageError):
            self.queries.list_messages(BOB, session_id=OTHER_SESSION)

    def test_reads_preserve_local_state_and_archived_values(self):
        self.save(sample(1))
        with closing(self.database.connect()) as connection, connection:
            connection.execute("UPDATE message_states SET is_read = 1, verification_state = 'verified'")
            original = tuple(connection.execute("SELECT * FROM envelopes").fetchone())
            original_state = tuple(connection.execute("SELECT * FROM message_states").fetchone())
        self.queries.get_messages_by_ids([identifier(1)])
        self.queries.list_conversations()
        self.queries.list_messages(BOB)
        with closing(self.database.connect()) as connection:
            self.assertEqual(tuple(connection.execute("SELECT * FROM envelopes").fetchone()), original)
            self.assertEqual(tuple(connection.execute("SELECT * FROM message_states").fetchone()), original_state)
