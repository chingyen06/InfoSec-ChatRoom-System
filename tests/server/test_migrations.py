import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError

from app.database import database
from app.migrations import SchemaMigrator

LEGACY_MESSAGES = """
CREATE TABLE messages (
    id UUID PRIMARY KEY,
    type VARCHAR(16) NOT NULL,
    version INTEGER NOT NULL,
    sender_id UUID NOT NULL,
    recipient_id UUID NOT NULL,
    sender_device_id UUID,
    recipient_device_id UUID,
    ciphertext TEXT NOT NULL,
    nonce VARCHAR(64),
    sequence NUMERIC(20, 0),
    signature TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (sender_device_id, recipient_device_id, sequence)
)
"""

INSERT = text(
    "INSERT INTO messages (id, type, version, sender_id, recipient_id, sender_device_id, recipient_device_id, "
    "ciphertext, sequence, session_id) VALUES (:id, 'message', 2, :user, :user, :sender, :recipient, 'x', 1, :session)"
)


@pytest.fixture
def legacy_schema():
    """在獨立 schema 建立舊版 messages 表；交易結束即回滾，不影響測試資料庫。"""
    schema = f"migration_{uuid.uuid4().hex[:8]}"
    with database.engine.connect() as connection:
        transaction = connection.begin()
        connection.execute(text(f"CREATE SCHEMA {schema}"))
        connection.execute(text(f"SET LOCAL search_path TO {schema}"))
        connection.execute(text(LEGACY_MESSAGES))
        try:
            yield connection
        finally:
            transaction.rollback()


def constraint_names(connection) -> set[str]:
    return set(
        connection.scalars(
            text(
                "SELECT c.conname FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace "
                "WHERE n.nspname = current_schema() AND c.contype = 'u'"
            )
        )
    )


def test_migration_preserves_data_and_replaces_constraint(legacy_schema):
    connection = legacy_schema
    user, sender, recipient = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    legacy_id = uuid.uuid4()
    connection.execute(
        text(
            "INSERT INTO messages (id, type, version, sender_id, recipient_id, sender_device_id, "
            "recipient_device_id, ciphertext, sequence) VALUES (:id, 'message', 2, :user, :user, :sender, :recipient, 'old', 1)"
        ),
        {"id": legacy_id, "user": user, "sender": sender, "recipient": recipient},
    )

    assert SchemaMigrator().run_on(connection) == [1, 2]
    assert SchemaMigrator().run_on(connection) == []

    row = connection.execute(text("SELECT ciphertext, session_id, delivered_at FROM messages WHERE id = :id"), {"id": legacy_id}).one()
    assert tuple(row) == ("old", None, None)
    assert constraint_names(connection) == {"uq_messages_device_session_sequence"}

    params = {"user": user, "sender": sender, "recipient": recipient}
    session = uuid.uuid4()
    connection.execute(INSERT, {**params, "id": uuid.uuid4(), "session": session})
    connection.execute(INSERT, {**params, "id": uuid.uuid4(), "session": uuid.uuid4()})
    savepoint = connection.begin_nested()
    with pytest.raises(IntegrityError):
        connection.execute(INSERT, {**params, "id": uuid.uuid4(), "session": session})
    savepoint.rollback()
