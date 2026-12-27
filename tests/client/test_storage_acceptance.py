"""Exercise legacy files through the production migration and query entry points."""

import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from client.domain import AccountScope
from client.storage import LocalDatabase, MessageRepository, SCHEMA_VERSION
from client.storage.migrations import MIGRATIONS, MigrationError, migrate
from client.storage.queries import MessageQueries
from tests.client.test_messages import ALICE, BOB, message_out
from tests.client.test_schema_v2 import (
    DEVICE,
    OTHER_SESSION,
    SERVER,
    SESSION,
    insert_v1_envelope,
    insert_v1_outbox,
)


class StorageAcceptanceTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="m2-storage-acceptance-")
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "legacy.sqlite3"
        self.database = LocalDatabase(self.path)
        self.scope = AccountScope(SERVER, ALICE)
        with closing(sqlite3.connect(self.path)) as connection:
            migrate(connection, MIGRATIONS[:1])

    def legacy_connection(self):
        connection = sqlite3.connect(self.path)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        return connection

    def test_legacy_file_upgrade_queries_and_reimport_preserve_stored_values(self):
        newest = message_out(session_id=SESSION.upper())
        older = message_out(
            id="00000000-0000-4000-8000-000000000001",
            session_id=SESSION,
            created_at="2026-12-01T02:20:30.123455Z",
        )
        other_server = "https://other.example.test/api"
        with closing(self.legacy_connection()) as connection:
            insert_v1_envelope(connection, older)
            insert_v1_envelope(connection, newest)
            insert_v1_envelope(connection, message_out(ciphertext="other-account"), account=BOB)
            insert_v1_envelope(connection, message_out(ciphertext="other-server"), server=other_server)
            local_id = insert_v1_outbox(
                connection,
                json.dumps({"type": "send_message", "data": {"session_id": SESSION}}),
            )
            connection.commit()
            originals = {
                table: [dict(row) for row in connection.execute(f"SELECT * FROM {table} ORDER BY rowid")]
                for table in ("envelopes", "outbox", "message_states")
            }

        self.database.initialize()
        queries = MessageQueries(self.database, self.scope)
        first = queries.list_messages(BOB, device_id=DEVICE, session_id=SESSION, limit=1)
        self.assertEqual([envelope.id for envelope in first.messages], [newest["id"]])
        self.assertEqual(first.messages[0].to_message_out(), newest)
        self.assertTrue(first.has_more)

        # A fresh database/query instance must be able to continue the upgraded file.
        reopened = LocalDatabase(self.path)
        second = MessageQueries(reopened, self.scope).list_messages(
            BOB, device_id=DEVICE, session_id=SESSION, limit=1, cursor=first.next_cursor,
        )
        self.assertEqual([envelope.to_message_out() for envelope in second.messages], [older])
        self.assertFalse(second.has_more)
        summaries = MessageQueries(reopened, self.scope).list_conversations()
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0].message_count, 2)
        self.assertEqual(summaries[0].last_message.to_message_out(), newest)
        for scope, ciphertext in (
            (AccountScope(SERVER, BOB), "other-account"),
            (AccountScope(other_server, ALICE), "other-server"),
        ):
            with self.subTest(scope=scope):
                result = MessageQueries(reopened, scope).get_messages_by_ids([newest["id"]])
                self.assertEqual(result[newest["id"]].to_message_out()["ciphertext"], ciphertext)

        result = MessageRepository(reopened, self.scope).import_messages_atomic([older, newest])
        self.assertEqual((result.inserted, result.skipped), (0, 2))
        with closing(reopened.connect()) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            for table, original_rows in originals.items():
                with self.subTest(table=table):
                    current = connection.execute(f"SELECT * FROM {table} ORDER BY rowid").fetchall()
                    self.assertEqual(len(current), len(original_rows))
                    for old, new in zip(original_rows, current):
                        self.assertEqual({key: new[key] for key in old}, old)
            outbox = connection.execute("SELECT * FROM outbox WHERE local_id = ?", (local_id,)).fetchone()
            self.assertEqual(outbox["session_id"], SESSION)
            self.assertIsInstance(outbox["created_at_us"], int)

    def test_failed_file_upgrade_rolls_back_and_can_be_repaired_and_retried(self):
        payload = message_out(session_id=SESSION)
        with closing(self.legacy_connection()) as connection:
            insert_v1_envelope(connection, payload)
            local_id = insert_v1_outbox(connection, "private-invalid-json")
            connection.commit()
            before = tuple(connection.iterdump())

        with self.assertRaises(MigrationError) as caught:
            self.database.initialize()
        self.assertNotIn("private-invalid-json", str(caught.exception))
        with closing(self.legacy_connection()) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 1)
            self.assertEqual(tuple(connection.iterdump()), before)
            # A separate connection can repair the rejected fixture without a lingering lock.
            connection.execute(
                "UPDATE outbox SET frame_json = ? WHERE local_id = ?",
                (json.dumps({"data": {"session_id": SESSION}}), local_id),
            )
            connection.commit()

        self.database.initialize()
        result = MessageQueries(LocalDatabase(self.path), self.scope).list_messages(BOB, session_id=SESSION)
        self.assertEqual([envelope.to_message_out() for envelope in result.messages], [payload])
        with closing(self.database.connect()) as connection:
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
            row = connection.execute("SELECT state, attempt_count, session_id FROM outbox").fetchone()
            self.assertEqual(tuple(row), ("unknown", 3, SESSION))

    def test_ambiguous_outbox_json_aborts_the_entire_file_upgrade(self):
        frames = (
            f'{{"data": {{"session_id": "{SESSION}", "session_id": "{OTHER_SESSION}"}}}}',
            f'{{"data": {{"session_id": "{SESSION}"}}, "data": {{"session_id": "{OTHER_SESSION}"}}}}',
        )
        for frame in frames:
            with self.subTest(frame=frame):
                with closing(self.legacy_connection()) as connection:
                    connection.execute("DELETE FROM outbox")
                    insert_v1_envelope(connection, message_out(session_id=SESSION))
                    insert_v1_outbox(connection, frame)
                    connection.commit()
                    before = tuple(connection.iterdump())
                with self.assertRaises(MigrationError):
                    self.database.initialize()
                with closing(self.legacy_connection()) as connection:
                    self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 1)
                    self.assertEqual(tuple(connection.iterdump()), before)
                    connection.execute("DELETE FROM message_states")
                    connection.execute("DELETE FROM envelopes")
                    connection.commit()


if __name__ == "__main__":
    unittest.main()
