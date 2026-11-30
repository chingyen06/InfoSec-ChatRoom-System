import json
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

from client.domain import AccountScope, AccountScopeError, EnvelopeValidationError
from client.storage import BatchImportResult, LocalDatabase, MessageConflictError, MessageRepository, MessageStorageError
from tests.client.test_messages import ALICE, BOB, CAROL, message_out

SERVER = "https://chat.example.test/api"
OTHER_SERVER = "https://other.example.test/api"


class MessageRepositoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.database = LocalDatabase(Path(temporary.name) / "client.sqlite3")
        self.alice = MessageRepository(self.database, AccountScope(SERVER, ALICE))
        self.bob = MessageRepository(self.database, AccountScope(SERVER, BOB))
        self.other_server = MessageRepository(self.database, AccountScope(OTHER_SERVER, ALICE))
        self.alice.save_account("alice")
        self.bob.save_account("bob")
        self.other_server.save_account("alice")

    def test_round_trip_survives_reopen_without_losing_any_fields(self):
        payload = message_out()
        self.alice.save_message(payload)
        reopened = MessageRepository(LocalDatabase(self.database.path), AccountScope(SERVER, ALICE))
        self.assertEqual(reopened.get_message(payload["id"]).to_message_out(), payload)

    def test_indexed_fields_extensions_and_uint64_match_the_original_payload(self):
        payload = message_out()
        self.alice.save_message(payload)
        with closing(self.database.connect()) as connection:
            row = connection.execute("SELECT * FROM envelopes").fetchone()
            for name in (
                "type", "version", "sender_id", "recipient_id", "sender_device_id",
                "recipient_device_id", "ciphertext", "nonce", "signature", "created_at",
            ):
                self.assertEqual(row[name], payload[name])
            self.assertEqual(row["sequence"], str(2**64 - 1))
            self.assertEqual(json.loads(row["raw_json"]), payload)
            self.assertEqual(json.loads(row["extensions_json"]), {
                "future_metadata": payload["future_metadata"], "extensions": payload["extensions"],
            })
            state = connection.execute("SELECT * FROM message_states").fetchone()
            self.assertEqual(state["verification_state"], "pending")
            self.assertEqual(state["decryption_state"], "pending")
            self.assertEqual(state["is_read"], 0)

    def test_same_message_id_is_isolated_between_servers(self):
        original = message_out()
        self.alice.save_message(original)
        self.assertIsNone(self.other_server.get_message(original["id"]))
        elsewhere = message_out(ciphertext="another-server-ciphertext")
        self.other_server.save_message(elsewhere)
        self.assertEqual(self.alice.get_message(original["id"]).to_message_out(), original)
        self.assertEqual(self.other_server.get_message(original["id"]).to_message_out(), elsewhere)

    def test_same_message_id_is_isolated_between_accounts(self):
        original = message_out()
        self.alice.save_message(original)
        self.assertIsNone(self.bob.get_message(original["id"]))
        bob_copy = message_out(future_metadata={"account_local_metadata": "bob"})
        self.bob.save_message(bob_copy)
        self.assertEqual(self.alice.get_message(original["id"]).to_message_out(), original)
        self.assertEqual(self.bob.get_message(original["id"]).to_message_out(), bob_copy)
        with closing(self.database.connect()) as connection:
            peers = {row[0]: row[1] for row in connection.execute("SELECT account_id, peer_id FROM conversations")}
            self.assertEqual(peers, {ALICE: BOB, BOB: ALICE})

    def test_sender_or_recipient_must_match_the_local_account(self):
        carol = MessageRepository(self.database, AccountScope(SERVER, CAROL))
        carol.save_account("carol")
        with self.assertRaises(AccountScopeError):
            carol.save_message(message_out())
        self.assertIsNone(carol.get_message(message_out()["id"]))
        with closing(self.database.connect()) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM conversations").fetchone()[0], 0)

    def test_unknown_scope_like_metadata_cannot_override_local_scope(self):
        payload = message_out(server_url=OTHER_SERVER, account_id=CAROL, peer_id=CAROL)
        self.alice.save_message(payload)
        self.assertEqual(self.alice.get_message(payload["id"]).to_message_out(), payload)
        self.assertIsNone(self.other_server.get_message(payload["id"]))
        with closing(self.database.connect()) as connection:
            row = connection.execute("SELECT server_url, account_id, peer_id FROM envelopes").fetchone()
            self.assertEqual(tuple(row), (SERVER, ALICE, BOB))

    def test_legacy_null_fields_are_saved_as_null(self):
        payload = message_out(version=1, sender_device_id=None, recipient_device_id=None,
                              sequence=None, nonce=None, signature=None)
        self.alice.save_message(payload)
        self.assertEqual(self.alice.get_message(payload["id"]).to_message_out(), payload)
        with closing(self.database.connect()) as connection:
            row = connection.execute("SELECT sequence, nonce, signature FROM envelopes").fetchone()
            self.assertEqual(tuple(row), (None, None, None))

    def test_unregistered_account_does_not_create_partial_message_data(self):
        carol = MessageRepository(self.database, AccountScope(SERVER, CAROL))
        with self.assertRaises(MessageStorageError):
            carol.save_message(message_out(recipient_id=CAROL))
        with closing(self.database.connect()) as connection:
            for table in ("conversations", "envelopes", "message_states"):
                self.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 0)

    def test_existing_message_is_never_replaced_by_a_second_insert(self):
        payload = message_out()
        self.alice.save_message(payload)
        with self.assertRaises(MessageConflictError) as caught:
            self.alice.save_message(message_out(ciphertext="private-replacement"))
        self.assertEqual(caught.exception.conflicts[0].message_id, payload["id"])
        self.assertEqual(caught.exception.conflicts[0].differing_fields, ("ciphertext",))
        self.assertNotIn("private-replacement", str(caught.exception))
        self.assertEqual(self.alice.get_message(payload["id"]).to_message_out(), payload)

    def test_corrupted_raw_message_cannot_leak_another_accounts_payload(self):
        payload = message_out()
        self.alice.save_message(payload)
        with closing(self.database.connect()) as connection, connection:
            connection.execute(
                "UPDATE envelopes SET raw_json = ? WHERE server_url = ? AND account_id = ? AND message_id = ?",
                (json.dumps(message_out(sender_id=CAROL)), SERVER, ALICE, payload["id"]),
            )
        with self.assertRaises(MessageStorageError):
            self.alice.get_message(payload["id"])

    def test_account_metadata_updates_do_not_touch_another_server(self):
        self.alice.save_account("alice-renamed")
        with closing(self.database.connect()) as connection:
            names = {row[0]: row[1] for row in connection.execute(
                "SELECT server_url, username FROM accounts WHERE account_id = ?", (ALICE,),
            )}
            self.assertEqual(names, {SERVER: "alice-renamed", OTHER_SERVER: "alice"})

    def test_duplicate_import_does_not_reset_local_state_or_received_time(self):
        payload = message_out()
        self.alice.save_message(payload)
        with closing(self.database.connect()) as connection, connection:
            connection.execute("UPDATE message_states SET is_read = 1, verification_state = 'verified'")
            connection.execute("UPDATE envelopes SET received_at = '2026-01-01T00:00:00Z'")
        result = self.alice.import_messages_atomic([payload, payload])
        self.assertEqual(result, BatchImportResult(inserted=0, skipped=2))
        self.assertEqual(self.alice.save_message(payload).to_message_out(), payload)
        with closing(self.database.connect()) as connection:
            row = connection.execute("SELECT is_read, verification_state FROM message_states").fetchone()
            self.assertEqual(tuple(row), (1, "verified"))
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM envelopes").fetchone()[0], 1)
            self.assertEqual(connection.execute("SELECT received_at FROM envelopes").fetchone()[0], "2026-01-01T00:00:00Z")

    def test_batch_counts_duplicates_in_both_input_and_database(self):
        first = message_out()
        second = message_out(id=str(uuid.uuid4()), sequence=1)
        self.assertEqual(self.alice.import_messages_atomic([first, first, second]), BatchImportResult(2, 1))
        self.assertEqual(self.alice.import_messages_atomic([first, first, second]), BatchImportResult(0, 3))
        self.assertEqual(self.alice.get_message(second["id"]).to_message_out(), second)

    def test_equivalent_message_keeps_the_original_snapshot(self):
        payload = message_out()
        self.alice.save_message(payload)
        duplicate = message_out(id=payload["id"].upper(), created_at="2026-12-01T02:20:30.123456Z")
        self.assertEqual(self.alice.import_messages_atomic([duplicate]), BatchImportResult(0, 1))
        self.assertEqual(self.alice.get_message(payload["id"]).to_message_out(), payload)

    def test_conflict_with_stored_message_rejects_all_new_messages(self):
        original = message_out()
        self.alice.save_message(original)
        new = message_out(id=str(uuid.uuid4()), recipient_id=CAROL)
        conflicting = message_out(signature="private-changed-signature", future_metadata={"changed": True})
        with self.assertRaises(MessageConflictError) as caught:
            self.alice.import_messages_atomic([new, conflicting])
        self.assertEqual(caught.exception.conflicts[0].differing_fields, ("extensions", "signature"))
        self.assertNotIn("private-changed-signature", str(caught.exception))
        self.assertIsNone(self.alice.get_message(new["id"]))
        self.assertEqual(self.alice.get_message(original["id"]).to_message_out(), original)
        with closing(self.database.connect()) as connection:
            self.assertEqual(connection.execute("SELECT COUNT(*) FROM conversations").fetchone()[0], 1)

    def test_conflicting_duplicates_within_a_batch_write_nothing(self):
        first = message_out()
        new = message_out(id=str(uuid.uuid4()))
        with self.assertRaises(MessageConflictError) as caught:
            self.alice.import_messages_atomic([new, first, message_out(ciphertext="private-conflict")])
        self.assertEqual(caught.exception.conflicts[0].differing_fields, ("ciphertext",))
        self.assertIsNone(self.alice.get_message(first["id"]))
        self.assertIsNone(self.alice.get_message(new["id"]))

    def test_database_error_rolls_back_partial_envelopes_conversations_and_states(self):
        baseline = message_out()
        self.alice.save_message(baseline)
        first = message_out(id=str(uuid.uuid4()), recipient_id=CAROL)
        failing = message_out(id=str(uuid.uuid4()), sequence=1)
        with closing(self.database.connect()) as connection, connection:
            connection.execute(
                "CREATE TRIGGER fail_message_state BEFORE INSERT ON message_states "
                f"WHEN NEW.message_id = '{failing['id']}' "
                "BEGIN SELECT RAISE(ABORT, 'private database failure'); END"
            )
        with self.assertRaises(MessageStorageError) as caught:
            self.alice.import_messages_atomic([first, failing])
        self.assertNotIn("private database failure", str(caught.exception))
        self.assertIsNone(self.alice.get_message(first["id"]))
        self.assertIsNone(self.alice.get_message(failing["id"]))
        self.assertEqual(self.alice.get_message(baseline["id"]).to_message_out(), baseline)
        with closing(self.database.connect()) as connection:
            for table in ("conversations", "envelopes", "message_states"):
                self.assertEqual(connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0], 1)

    def test_invalid_later_input_rejects_the_entire_batch(self):
        valid = message_out()
        for invalid, expected_error in (
            (message_out(id=str(uuid.uuid4()), sequence=2**64), EnvelopeValidationError),
            (message_out(id=str(uuid.uuid4()), sender_id=CAROL), AccountScopeError),
        ):
            with self.subTest(expected_error=expected_error), self.assertRaises(expected_error):
                self.alice.import_messages_atomic([valid, invalid])
            self.assertIsNone(self.alice.get_message(valid["id"]))

    def test_interrupted_input_iterator_does_not_import_a_partial_batch(self):
        payload = message_out()

        def interrupted():
            yield payload
            raise RuntimeError("input interrupted")

        with self.assertRaises(RuntimeError):
            self.alice.import_messages_atomic(interrupted())
        self.assertIsNone(self.alice.get_message(payload["id"]))

    def test_two_concurrent_importers_insert_once_and_skip_once(self):
        payload = message_out()
        barrier = threading.Barrier(2)

        def import_message():
            barrier.wait(timeout=10)
            return self.alice.import_messages_atomic([payload])

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(import_message) for _ in range(2)]
            results = [future.result(timeout=15) for future in futures]
        self.assertCountEqual(results, [BatchImportResult(1, 0), BatchImportResult(0, 1)])
        self.assertEqual(self.alice.get_message(payload["id"]).to_message_out(), payload)

    def test_large_batch_lookup_handles_multiple_parameter_chunks(self):
        payloads = [message_out(id=str(uuid.uuid4()), sequence=index + 1) for index in range(503)]
        self.assertEqual(self.alice.import_messages_atomic(payloads), BatchImportResult(503, 0))
        self.assertEqual(self.alice.import_messages_atomic(reversed(payloads)), BatchImportResult(0, 503))

    def test_batch_deduplication_remains_scoped_to_server_and_account(self):
        payload = message_out()
        self.alice.save_message(payload)
        for repository in (self.bob, self.other_server):
            different = message_out(ciphertext="another-local-scope")
            self.assertEqual(repository.import_messages_atomic([different, different]), BatchImportResult(1, 1))
        self.assertEqual(self.alice.get_message(payload["id"]).to_message_out(), payload)

    def test_batch_preserves_sequences_above_signed_integer_range(self):
        payloads = [message_out(id=str(uuid.uuid4()), sequence=value) for value in (2**63, 2**64 - 1)]
        self.assertEqual(self.alice.import_messages_atomic(payloads), BatchImportResult(2, 0))
        for payload in payloads:
            self.assertEqual(self.alice.get_message(payload["id"]).to_message_out(), payload)
        with closing(self.database.connect()) as connection:
            values = {row[0] for row in connection.execute("SELECT sequence FROM envelopes")}
            self.assertEqual(values, {str(2**63), str(2**64 - 1)})

    def test_empty_batch_does_not_create_a_database(self):
        path = self.database.path.parent / "not-created" / "empty.sqlite3"
        repository = MessageRepository(LocalDatabase(path), self.alice.scope)
        self.assertEqual(repository.import_messages_atomic([]), BatchImportResult(0, 0))
        self.assertFalse(path.exists())

    def test_corrupted_existing_message_rejects_the_batch(self):
        payload = message_out()
        self.alice.save_message(payload)
        with closing(self.database.connect()) as connection, connection:
            connection.execute("UPDATE envelopes SET raw_json = 'invalid JSON'")
        new = message_out(id=str(uuid.uuid4()))
        with self.assertRaises(MessageStorageError):
            self.alice.import_messages_atomic([new, payload])
        self.assertIsNone(self.alice.get_message(new["id"]))
