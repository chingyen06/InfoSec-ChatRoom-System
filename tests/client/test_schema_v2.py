import json
import sqlite3
import tempfile
import unittest
import uuid
from contextlib import closing
from pathlib import Path

from client.domain import AccountScope, EnvelopeValidationError, MessageEnvelope
from client.domain.message_metadata import MessageMetadataError, normalize_session_id, utc_microseconds
from client.storage import LocalDatabase, MessageConflictError, MessageRepository, SCHEMA_VERSION
from client.storage.migrations import MIGRATIONS, MigrationError, migrate
from tests.client.test_messages import ALICE, BOB, message_out

SERVER = "https://chat.example.test/api"
SESSION = "11111111-1111-4111-8111-111111111111"
OTHER_SESSION = "22222222-2222-4222-8222-222222222222"
DEVICE = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
PEER_DEVICE = "ffffffff-ffff-4fff-8fff-ffffffffffff"


def seed_scope(connection, server=SERVER, account=ALICE):
    peer = BOB if account == ALICE else ALICE
    connection.execute(
        "INSERT OR IGNORE INTO accounts (server_url, account_id, username) VALUES (?, ?, ?)",
        (server, account, "user-" + account),
    )
    connection.execute(
        "INSERT OR IGNORE INTO conversations (server_url, account_id, peer_id) VALUES (?, ?, ?)",
        (server, account, peer),
    )
    connection.execute(
        "INSERT OR IGNORE INTO local_devices (server_url, account_id, device_id, name) VALUES (?, ?, ?, ?)",
        (server, account, DEVICE, "test-device"),
    )
    return peer


def insert_v1_envelope(connection, payload, *, server=SERVER, account=ALICE):
    peer = seed_scope(connection, server, account)
    # Deliberately preserve whitespace, Unicode and the old extensions projection.
    raw = json.dumps(payload, ensure_ascii=False, indent=2)
    extras = json.dumps({"session_id": payload.get("session_id"), "old_unknown": {"keep": "原值"}}, indent=2)
    connection.execute(
        """
        INSERT INTO envelopes (
            server_url, account_id, message_id, peer_id, type, version,
            sender_id, recipient_id, sender_device_id, recipient_device_id,
            ciphertext, nonce, sequence, signature, created_at, extensions_json, raw_json
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            server, account, payload["id"], peer, payload["type"], payload["version"],
            payload["sender_id"], payload["recipient_id"], payload["sender_device_id"], payload["recipient_device_id"],
            payload["ciphertext"], payload["nonce"], str(payload["sequence"]) if payload["sequence"] is not None else None,
            payload["signature"], payload["created_at"], extras, raw,
        ),
    )
    connection.execute(
        "INSERT INTO message_states (server_url, account_id, message_id, is_read) VALUES (?, ?, ?, 1)",
        (server, account, payload["id"]),
    )


def insert_v1_outbox(connection, frame_json, *, created_at="2026-12-01T10:20:30.123456+08:00"):
    seed_scope(connection)
    local_id = str(uuid.uuid4())
    connection.execute(
        """
        INSERT INTO outbox (
            server_url, account_id, local_id, peer_id, sender_device_id, recipient_device_id,
            sequence, type, frame_json, state, attempt_count, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'message', ?, 'unknown', 3, ?)
        """,
        (SERVER, ALICE, local_id, BOB, DEVICE, PEER_DEVICE, str(2**64 - 1), frame_json, created_at),
    )
    return local_id


class MetadataProjectionTests(unittest.TestCase):
    def test_utc_microseconds_are_exact_for_offsets_epoch_and_far_future_dates(self):
        self.assertEqual(utc_microseconds("1970-01-01T00:00:00Z"), 0)
        self.assertEqual(utc_microseconds("1969-12-31T23:59:59.999999Z"), -1)
        self.assertEqual(utc_microseconds("1970-01-01T00:00:00.000001Z"), 1)
        self.assertEqual(utc_microseconds("1970-01-01T08:00:00.000001+08:00"), 1)
        self.assertEqual(utc_microseconds("9999-12-31T23:59:59.999999Z"), 253402300799999999)
        self.assertEqual(
            utc_microseconds("9999-12-31T23:59:59.999999Z")
            - utc_microseconds("9999-12-31T23:59:59.999998Z"),
            1,
        )

    def test_legacy_null_sessions_are_distinct_from_an_explicit_invalid_session(self):
        self.assertIsNone(normalize_session_id(None))
        self.assertEqual(normalize_session_id(SESSION.upper()), SESSION)
        for value in ("", "private-invalid-id", "11111111-1111-1111-8111-111111111111", 1, True):
            with self.subTest(value=value), self.assertRaises(MessageMetadataError) as caught:
                normalize_session_id(value)
            self.assertNotIn("private", str(caught.exception))

    def test_invalid_or_out_of_utc_range_times_are_rejected_without_values(self):
        for value in (
            "private-invalid-time", "2026-12-01T10:00:00", None,
            "0001-01-01T00:00:00+01:00", "9999-12-31T23:59:59-01:00",
        ):
            with self.subTest(value=value), self.assertRaises(MessageMetadataError) as caught:
                utc_microseconds(value)
            self.assertNotIn("private", str(caught.exception))

    def test_session_is_first_class_but_original_json_shape_is_preserved(self):
        payload = message_out(session_id=SESSION.upper())
        envelope = MessageEnvelope.from_message_out(payload)
        self.assertEqual(envelope.session_id, SESSION)
        self.assertEqual(envelope.to_message_out(), payload)
        self.assertNotIn("session_id", envelope.extensions())
        legacy = MessageEnvelope.from_message_out(message_out())
        explicit_null = MessageEnvelope.from_message_out(message_out(session_id=None))
        self.assertIsNone(legacy.session_id)
        self.assertNotIn("session_id", legacy.to_message_out())
        self.assertEqual(legacy.differing_fields(explicit_null), ())
        changed = MessageEnvelope.from_message_out(message_out(session_id=OTHER_SESSION))
        self.assertEqual(envelope.differing_fields(changed), ("session_id",))


class SchemaV2UpgradeTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.addCleanup(self.connection.close)
        migrate(self.connection, MIGRATIONS[:1])

    def test_upgrade_preserves_every_old_value_and_projects_session_and_time(self):
        payload = message_out(session_id=SESSION.upper())
        insert_v1_envelope(self.connection, payload)
        self.connection.commit()
        old_row = self.connection.execute("SELECT * FROM envelopes").fetchone()
        old_state = self.connection.execute("SELECT * FROM message_states").fetchone()
        migrate(self.connection)
        upgraded = self.connection.execute("SELECT * FROM envelopes").fetchone()
        self.assertEqual(upgraded[:len(old_row)], old_row)
        self.assertEqual(upgraded[-2:], (SESSION, utc_microseconds(payload["created_at"])))
        self.assertEqual(self.connection.execute("SELECT * FROM message_states").fetchone(), old_state)
        self.assertEqual(self.connection.execute("SELECT sequence FROM envelopes").fetchone()[0], str(2**64 - 1))
        self.assertEqual(self.connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)

    def test_missing_and_null_sessions_in_legacy_v1_and_v2_are_not_generated(self):
        payloads = [
            message_out(id=str(uuid.uuid4()), version=1, sender_device_id=None, recipient_device_id=None,
                        sequence=None, nonce=None, signature=None),
            message_out(id=str(uuid.uuid4())),
            message_out(id=str(uuid.uuid4()), session_id=None),
        ]
        for payload in payloads:
            insert_v1_envelope(self.connection, payload)
        self.connection.commit()
        migrate(self.connection)
        for message_id, session_id, raw_json in self.connection.execute("SELECT message_id, session_id, raw_json FROM envelopes"):
            self.assertIsNone(session_id)
            self.assertEqual(json.loads(raw_json), next(payload for payload in payloads if payload["id"] == message_id))

    def test_backfill_uses_the_complete_server_account_and_message_key(self):
        for server, account, session in (
            (SERVER, ALICE, SESSION),
            ("https://other.example.test/api", ALICE, OTHER_SESSION),
            (SERVER, BOB, None),
        ):
            insert_v1_envelope(self.connection, message_out(session_id=session), server=server, account=account)
        self.connection.commit()
        migrate(self.connection)
        rows = {(row[0], row[1]): row[2] for row in self.connection.execute(
            "SELECT server_url, account_id, session_id FROM envelopes"
        )}
        self.assertEqual(rows, {(SERVER, ALICE): SESSION,
                                ("https://other.example.test/api", ALICE): OTHER_SESSION, (SERVER, BOB): None})

    def test_full_and_flat_outbox_frames_are_preserved_without_resetting_retry_state(self):
        frames = (
            json.dumps({"v": 1, "type": "message", "data": {"session_id": SESSION.upper(), "opaque": "原封包"}}, indent=2),
            json.dumps({"version": 2, "ciphertext": "legacy-without-session"}),
        )
        for frame in frames:
            insert_v1_outbox(self.connection, frame)
        self.connection.commit()
        before = list(self.connection.execute("SELECT * FROM outbox ORDER BY local_id"))
        frame_column = [row[1] for row in self.connection.execute("PRAGMA table_info(outbox)")].index("frame_json")
        migrate(self.connection)
        after = list(self.connection.execute("SELECT * FROM outbox ORDER BY local_id"))
        for old, new in zip(before, after):
            self.assertEqual(new[:len(old)], old)
            expected = SESSION if old[frame_column] == frames[0] else None
            self.assertEqual(new[-2:], (expected, utc_microseconds("2026-12-01T10:20:30.123456+08:00")))

    def test_sort_key_orders_different_timezone_strings_by_instant(self):
        earlier = message_out(id=str(uuid.uuid4()), created_at="2026-12-01T10:00:00+08:00")
        later = message_out(id=str(uuid.uuid4()), created_at="2026-12-01T03:00:00Z")
        for payload in (later, earlier):
            insert_v1_envelope(self.connection, payload)
        self.connection.commit()
        migrate(self.connection)
        ordered = [row[0] for row in self.connection.execute("SELECT message_id FROM envelopes ORDER BY created_at_us, message_id")]
        self.assertEqual(ordered, [earlier["id"], later["id"]])

    def test_late_outbox_failure_rolls_back_backfill_ddl_indexes_and_version(self):
        insert_v1_envelope(self.connection, message_out(session_id=SESSION))
        local_id = insert_v1_outbox(self.connection, "private-invalid-json")
        self.connection.commit()
        original = self.connection.execute("SELECT * FROM envelopes").fetchone()
        with self.assertRaises(MigrationError) as caught:
            migrate(self.connection)
        self.assertNotIn("private", str(caught.exception))
        self.assertEqual(self.connection.execute("PRAGMA user_version").fetchone()[0], 1)
        for table in ("envelopes", "outbox"):
            columns = {row[1] for row in self.connection.execute(f"PRAGMA table_info({table})")}
            self.assertNotIn("session_id", columns)
            self.assertNotIn("created_at_us", columns)
        self.assertEqual(self.connection.execute("SELECT * FROM envelopes").fetchone(), original)
        self.assertEqual(self.connection.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE name = 'idx_envelopes_session_utc'"
        ).fetchone()[0], 0)
        with self.connection:
            self.connection.execute("UPDATE outbox SET frame_json = ? WHERE local_id = ?", ('{"data":{}}', local_id))
        migrate(self.connection)
        self.assertEqual(self.connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)

    def test_bad_session_and_bad_timestamp_do_not_partially_upgrade(self):
        for overrides in ({"session_id": "private-invalid-session"},
                          {"created_at": "0001-01-01T00:00:00+01:00"}):
            with self.subTest(overrides=overrides), closing(sqlite3.connect(":memory:")) as connection:
                connection.execute("PRAGMA foreign_keys = ON")
                migrate(connection, MIGRATIONS[:1])
                insert_v1_envelope(connection, message_out(**overrides))
                connection.commit()
                before = connection.execute("SELECT raw_json FROM envelopes").fetchone()[0]
                with self.assertRaises(MigrationError):
                    migrate(connection)
                self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 1)
                self.assertEqual(connection.execute("SELECT raw_json FROM envelopes").fetchone()[0], before)

    def test_upgrade_is_idempotent_and_adds_session_and_utc_indexes(self):
        insert_v1_envelope(self.connection, message_out(session_id=SESSION))
        self.connection.commit()
        migrate(self.connection)
        before = self.connection.execute("SELECT * FROM envelopes").fetchone()
        migrate(self.connection)
        self.assertEqual(self.connection.execute("SELECT * FROM envelopes").fetchone(), before)
        indexes = {row[0] for row in self.connection.execute("SELECT name FROM sqlite_master WHERE type = 'index'")}
        self.assertTrue({"idx_envelopes_conversation_utc", "idx_envelopes_session_utc",
                         "idx_envelopes_device_session_sequence", "idx_outbox_device_session_sequence",
                         "idx_outbox_state_utc"}.issubset(indexes))


class RepositoryV2WriteTests(unittest.TestCase):
    def test_new_writes_fill_both_projections_and_keep_original_json(self):
        with tempfile.TemporaryDirectory() as directory:
            database = LocalDatabase(Path(directory) / "client.sqlite3")
            repository = MessageRepository(database, AccountScope(SERVER, ALICE))
            repository.save_account("alice")
            payload = message_out(session_id=SESSION.upper())
            saved = repository.save_message(payload)
            self.assertEqual(saved.session_id, SESSION)
            self.assertEqual(repository.get_message(saved.id).to_message_out(), payload)
            with closing(database.connect()) as connection:
                row = connection.execute("SELECT session_id, created_at_us, extensions_json FROM envelopes").fetchone()
                self.assertEqual(row["session_id"], SESSION)
                self.assertEqual(row["created_at_us"], saved.created_at_us)
                self.assertNotIn("session_id", json.loads(row["extensions_json"]))
            with self.assertRaises(MessageConflictError) as caught:
                repository.save_message(message_out(session_id=OTHER_SESSION))
            self.assertEqual(caught.exception.conflicts[0].differing_fields, ("session_id",))
            with self.assertRaises(EnvelopeValidationError):
                repository.save_message(message_out(id=str(uuid.uuid4()), session_id="private-invalid-id"))
