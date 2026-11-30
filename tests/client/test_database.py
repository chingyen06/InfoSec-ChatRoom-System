import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from client.storage import LocalDatabase, LocalDatabaseError, SCHEMA_VERSION, UnsupportedSchemaError
from client.storage.migrations import APPLICATION_ID, MIGRATIONS, Migration, MigrationError, migrate


class DatabaseSchemaTests(unittest.TestCase):
    def setUp(self):
        self.connection = sqlite3.connect(":memory:")
        self.connection.execute("PRAGMA foreign_keys = ON")
        self.addCleanup(self.connection.close)
        migrate(self.connection)

    def test_schema_contains_all_required_stores_and_safe_defaults(self):
        tables = {row[0] for row in self.connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        self.assertEqual(tables, {
            "accounts", "local_devices", "conversations", "envelopes",
            "outbox", "message_states", "sync_checkpoints",
        })
        self.assertEqual(self.connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        self.assertEqual(self.connection.execute("PRAGMA application_id").fetchone()[0], APPLICATION_ID)
        self.connection.execute("INSERT INTO accounts (server_url, account_id, username) VALUES ('s', 'a', 'alice')")
        self.connection.execute(
            "INSERT INTO sync_checkpoints (server_url, account_id, source_name) VALUES ('s', 'a', 'recent')"
        )
        self.assertEqual(self.connection.execute("SELECT is_complete_history FROM sync_checkpoints").fetchone()[0], 0)
        self.assertEqual(list(self.connection.execute("PRAGMA foreign_key_check")), [])

    def test_foreign_keys_reject_records_without_local_account(self):
        with self.assertRaises(sqlite3.IntegrityError):
            self.connection.execute(
                "INSERT INTO conversations (server_url, account_id, peer_id) VALUES ('s', 'missing', 'peer')"
            )

    def test_failed_upgrade_rolls_back_ddl_data_and_version(self):
        self.connection.execute("INSERT INTO accounts (server_url, account_id, username) VALUES ('s', 'a', 'alice')")
        self.connection.commit()
        bad_upgrade = MIGRATIONS + (Migration(SCHEMA_VERSION + 1, (
            "ALTER TABLE accounts ADD COLUMN upgrade_marker TEXT",
            "UPDATE accounts SET username = 'changed'",
            "INSERT INTO non_existent_table VALUES (1)",
        )),)
        with self.assertRaises(MigrationError) as caught:
            migrate(self.connection, bad_upgrade)
        self.assertNotIn("non_existent_table", str(caught.exception))
        columns = {row[1] for row in self.connection.execute("PRAGMA table_info(accounts)")}
        self.assertNotIn("upgrade_marker", columns)
        self.assertEqual(self.connection.execute("SELECT username FROM accounts").fetchone()[0], "alice")
        self.assertEqual(self.connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION)
        self.assertFalse(self.connection.in_transaction)

    def test_future_upgrade_keeps_data_and_is_not_reapplied(self):
        self.connection.execute("INSERT INTO accounts (server_url, account_id, username) VALUES ('s', 'a', 'alice')")
        self.connection.commit()
        upgrade = MIGRATIONS + (Migration(SCHEMA_VERSION + 1, (
            "ALTER TABLE accounts ADD COLUMN upgrade_marker TEXT DEFAULT 'preserved'",
        )),)
        migrate(self.connection, upgrade)
        migrate(self.connection, upgrade)
        self.assertEqual(self.connection.execute("SELECT username, upgrade_marker FROM accounts").fetchone(),
                         ("alice", "preserved"))
        self.assertEqual(self.connection.execute("PRAGMA user_version").fetchone()[0], SCHEMA_VERSION + 1)

    def test_failed_first_migration_leaves_no_partial_schema_or_identity(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            with self.assertRaises(MigrationError):
                migrate(connection, (Migration(1, ("CREATE TABLE partial (id INTEGER)", "INVALID SQL")),))
            self.assertEqual(list(connection.execute("SELECT name FROM sqlite_master")), [])
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 0)
            self.assertEqual(connection.execute("PRAGMA application_id").fetchone()[0], 0)

    def test_unknown_database_is_preserved(self):
        with closing(sqlite3.connect(":memory:")) as connection:
            connection.execute("CREATE TABLE personal_data (value TEXT)")
            connection.execute("INSERT INTO personal_data VALUES ('keep')")
            connection.commit()
            with self.assertRaises(UnsupportedSchemaError):
                migrate(connection)
            self.assertEqual(connection.execute("SELECT value FROM personal_data").fetchone()[0], "keep")
            self.assertEqual(connection.execute("PRAGMA application_id").fetchone()[0], 0)
            self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], 0)

    def test_other_application_and_future_schema_are_not_modified(self):
        for application_id, version in ((123, 0), (APPLICATION_ID, SCHEMA_VERSION + 1), (0, 7)):
            with self.subTest(application_id=application_id, version=version):
                with closing(sqlite3.connect(":memory:")) as connection:
                    connection.execute(f"PRAGMA application_id = {application_id}")
                    connection.execute(f"PRAGMA user_version = {version}")
                    with self.assertRaises(UnsupportedSchemaError):
                        migrate(connection)
                    self.assertEqual(connection.execute("PRAGMA application_id").fetchone()[0], application_id)
                    self.assertEqual(connection.execute("PRAGMA user_version").fetchone()[0], version)
                    self.assertEqual(list(connection.execute("SELECT name FROM sqlite_master")), [])

    def test_upgrade_does_not_commit_callers_pending_work(self):
        self.connection.execute("INSERT INTO accounts (server_url, account_id, username) VALUES ('s', 'a', 'alice')")
        with self.assertRaises(MigrationError):
            migrate(self.connection)
        self.assertTrue(self.connection.in_transaction)
        self.connection.rollback()
        self.assertEqual(self.connection.execute("SELECT COUNT(*) FROM accounts").fetchone()[0], 0)


class DatabaseFileTests(unittest.TestCase):
    def test_reopen_keeps_data_and_enables_foreign_keys_on_every_connection(self):
        with tempfile.TemporaryDirectory() as directory:
            database = LocalDatabase(Path(directory) / "nested" / "client.sqlite3")
            with closing(database.connect()) as connection:
                self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                with connection:
                    connection.execute(
                        "INSERT INTO accounts (server_url, account_id, username) VALUES ('s', 'a', 'alice')"
                    )
            database.initialize()
            with closing(database.connect()) as connection:
                self.assertEqual(connection.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                self.assertEqual(connection.execute("SELECT username FROM accounts").fetchone()[0], "alice")

    def test_invalid_database_does_not_leak_file_content_or_path(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "private-path"
            path.write_bytes(b"private-content is not a SQLite database")
            with self.assertRaises(LocalDatabaseError) as caught:
                LocalDatabase(path).initialize()
            self.assertNotIn("private", str(caught.exception))
            self.assertEqual(path.read_bytes(), b"private-content is not a SQLite database")
