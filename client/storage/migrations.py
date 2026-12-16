"""Ordered schema changes, applied atomically using SQLite user_version.

Append migrations instead of editing a released version. Execute statements
individually: sqlite3.executescript() can commit an existing transaction.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from dataclasses import dataclass

from client.storage.schema_v2 import backfill_message_metadata

APPLICATION_ID = 0x49435232  # ICR2: identifies this client's database files.


class LocalDatabaseError(Exception):
    """A local storage failure whose message contains no data or file paths."""


class MigrationError(LocalDatabaseError):
    """Schema initialization or upgrade failed."""


class UnsupportedSchemaError(LocalDatabaseError):
    """The database is unknown or newer than this client supports."""


@dataclass(frozen=True)
class Migration:
    version: int
    statements: tuple[str, ...]
    backfill: Callable[[sqlite3.Connection], None] | None = None


MIGRATIONS = (
    Migration(1, (
        """
        CREATE TABLE accounts (
            server_url TEXT NOT NULL,
            account_id TEXT NOT NULL,
            username TEXT NOT NULL,
            settings_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            PRIMARY KEY (server_url, account_id),
            UNIQUE (server_url, username)
        )
        """,
        """
        CREATE TABLE local_devices (
            server_url TEXT NOT NULL,
            account_id TEXT NOT NULL,
            device_id TEXT NOT NULL,
            name TEXT NOT NULL,
            x25519_public_key TEXT,
            ed25519_public_key TEXT,
            x25519_key_ref TEXT,
            ed25519_key_ref TEXT,
            status TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'revoked', 'missing_keys')),
            is_current INTEGER NOT NULL DEFAULT 0 CHECK (is_current IN (0, 1)),
            settings_json TEXT NOT NULL DEFAULT '{}',
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            PRIMARY KEY (server_url, account_id, device_id),
            FOREIGN KEY (server_url, account_id) REFERENCES accounts (server_url, account_id)
        )
        """,
        """
        CREATE UNIQUE INDEX idx_local_devices_current
        ON local_devices (server_url, account_id) WHERE is_current = 1
        """,
        """
        CREATE TABLE conversations (
            server_url TEXT NOT NULL,
            account_id TEXT NOT NULL,
            peer_id TEXT NOT NULL,
            peer_username TEXT,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            PRIMARY KEY (server_url, account_id, peer_id),
            FOREIGN KEY (server_url, account_id) REFERENCES accounts (server_url, account_id)
        )
        """,
        # sequence is decimal TEXT, since SQLite INTEGER cannot hold all uint64 values.
        # Protocol, JSON and account ownership validation belong in the repository.
        """
        CREATE TABLE envelopes (
            server_url TEXT NOT NULL,
            account_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            peer_id TEXT NOT NULL,
            type TEXT NOT NULL,
            version INTEGER NOT NULL,
            sender_id TEXT NOT NULL,
            recipient_id TEXT NOT NULL,
            sender_device_id TEXT,
            recipient_device_id TEXT,
            ciphertext TEXT NOT NULL,
            nonce TEXT,
            sequence TEXT,
            signature TEXT,
            created_at TEXT NOT NULL,
            received_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            extensions_json TEXT NOT NULL DEFAULT '{}',
            raw_json TEXT NOT NULL,
            PRIMARY KEY (server_url, account_id, message_id),
            FOREIGN KEY (server_url, account_id, peer_id)
                REFERENCES conversations (server_url, account_id, peer_id)
        )
        """,
        """
        CREATE INDEX idx_envelopes_conversation
        ON envelopes (server_url, account_id, peer_id, created_at, message_id)
        """,
        """
        CREATE INDEX idx_envelopes_device_sequence
        ON envelopes (server_url, account_id, sender_device_id, recipient_device_id, sequence)
        """,
        """
        CREATE TABLE outbox (
            server_url TEXT NOT NULL,
            account_id TEXT NOT NULL,
            local_id TEXT NOT NULL,
            peer_id TEXT NOT NULL,
            sender_device_id TEXT NOT NULL,
            recipient_device_id TEXT NOT NULL,
            sequence TEXT NOT NULL,
            type TEXT NOT NULL,
            version INTEGER NOT NULL DEFAULT 2 CHECK (version = 2),
            frame_json TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'pending'
                CHECK (state IN ('pending', 'sending', 'stored', 'unknown', 'failed', 'cancelled')),
            attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
            server_message_id TEXT,
            last_error_code TEXT,
            created_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            PRIMARY KEY (server_url, account_id, local_id),
            FOREIGN KEY (server_url, account_id, peer_id)
                REFERENCES conversations (server_url, account_id, peer_id),
            FOREIGN KEY (server_url, account_id, sender_device_id)
                REFERENCES local_devices (server_url, account_id, device_id),
            FOREIGN KEY (server_url, account_id, server_message_id)
                REFERENCES envelopes (server_url, account_id, message_id)
        )
        """,
        """
        CREATE INDEX idx_outbox_state
        ON outbox (server_url, account_id, state, created_at, local_id)
        """,
        """
        CREATE TABLE message_states (
            server_url TEXT NOT NULL,
            account_id TEXT NOT NULL,
            message_id TEXT NOT NULL,
            verification_state TEXT NOT NULL DEFAULT 'pending'
                CHECK (verification_state IN ('pending', 'verified', 'rejected', 'missing_key', 'unsupported')),
            decryption_state TEXT NOT NULL DEFAULT 'pending'
                CHECK (decryption_state IN ('pending', 'decrypted', 'missing_key', 'failed', 'unsupported')),
            is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
            last_error_code TEXT,
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            PRIMARY KEY (server_url, account_id, message_id),
            FOREIGN KEY (server_url, account_id, message_id)
                REFERENCES envelopes (server_url, account_id, message_id) ON DELETE CASCADE
        )
        """,
        """
        CREATE TABLE sync_checkpoints (
            server_url TEXT NOT NULL,
            account_id TEXT NOT NULL,
            source_name TEXT NOT NULL,
            cursor TEXT,
            is_complete_history INTEGER NOT NULL DEFAULT 0 CHECK (is_complete_history IN (0, 1)),
            updated_at TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
            PRIMARY KEY (server_url, account_id, source_name),
            FOREIGN KEY (server_url, account_id) REFERENCES accounts (server_url, account_id)
        )
        """,
    )),
    Migration(2, (
        "ALTER TABLE envelopes ADD COLUMN session_id TEXT",
        "ALTER TABLE envelopes ADD COLUMN created_at_us INTEGER",
        "ALTER TABLE outbox ADD COLUMN session_id TEXT",
        "ALTER TABLE outbox ADD COLUMN created_at_us INTEGER",
        """
        CREATE INDEX idx_envelopes_conversation_utc
        ON envelopes (server_url, account_id, peer_id, created_at_us, message_id)
        """,
        """
        CREATE INDEX idx_envelopes_session_utc
        ON envelopes (server_url, account_id, session_id, created_at_us, message_id)
        """,
        """
        CREATE INDEX idx_envelopes_device_session_sequence
        ON envelopes (server_url, account_id, sender_device_id, recipient_device_id, session_id, sequence)
        """,
        """
        CREATE INDEX idx_outbox_device_session_sequence
        ON outbox (server_url, account_id, sender_device_id, recipient_device_id, session_id, sequence)
        """,
        """
        CREATE INDEX idx_outbox_state_utc
        ON outbox (server_url, account_id, state, created_at_us, local_id)
        """,
    ), backfill=backfill_message_metadata),
)

SCHEMA_VERSION = MIGRATIONS[-1].version


def migrate(connection: sqlite3.Connection, migrations: tuple[Migration, ...] = MIGRATIONS) -> None:
    """Apply pending versions in one transaction, preserving data on failure.

    Call with an idle connection and foreign_keys enabled. The optional migration
    sequence allows verification of future upgrade paths before release.
    """
    if not migrations or any(type(item.version) is not int or item.version != index
                             for index, item in enumerate(migrations, start=1)):
        raise MigrationError("Migration versions must be consecutive, starting at one")
    if connection.in_transaction:
        raise MigrationError("Schema upgrades require an idle database connection")
    try:
        connection.execute("BEGIN IMMEDIATE")
        application_id = connection.execute("PRAGMA application_id").fetchone()[0]
        version = connection.execute("PRAGMA user_version").fetchone()[0]
        if application_id not in (0, APPLICATION_ID):
            raise UnsupportedSchemaError("Database belongs to a different application")
        if application_id == 0:
            existing = connection.execute(
                "SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%' LIMIT 1"
            ).fetchone()
            if version != 0 or existing is not None:
                raise UnsupportedSchemaError("Database has an unrecognized schema")
        if version < 0 or version > migrations[-1].version:
            raise UnsupportedSchemaError("Database schema is newer than this client supports")
        for migration in migrations:
            if migration.version <= version:
                continue
            for statement in migration.statements:
                connection.execute(statement)
            if migration.backfill is not None:
                migration.backfill(connection)
            connection.execute(f"PRAGMA user_version = {migration.version}")
        if application_id == 0:
            connection.execute(f"PRAGMA application_id = {APPLICATION_ID}")
        connection.commit()
    except (sqlite3.Error, ValueError, OverflowError, RecursionError):
        connection.rollback()
        raise MigrationError("Local database schema upgrade failed") from None
    except BaseException:
        connection.rollback()
        raise
