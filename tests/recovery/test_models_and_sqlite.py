"""M1 tests: MessageRecord validation, canonicalization, and SQLiteMessageRepository."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from client.recovery.adapters.sqlite_repository import SQLiteMessageRepository
from client.recovery.errors import (
    AccountScopeError,
    MessageConflictError,
    RepositoryTransactionError,
    ValidationError,
)
from client.recovery.interfaces import MessageRepository
from client.recovery.models import MessageRecord
from tests.recovery.conftest import make_message


def test_sqlite_repository_implements_protocol() -> None:
    with SQLiteMessageRepository(":memory:") as repo:
        assert isinstance(repo, MessageRepository)


def test_message_record_validation_and_normalization(
    alice_id: uuid.UUID,
    bob_id: uuid.UUID,
) -> None:
    msg_id = uuid.uuid4()
    plus8 = timezone(timedelta(hours=8))
    msg = MessageRecord(
        id=str(msg_id).upper(),
        sender_id=str(alice_id),
        recipient_id=str(bob_id),
        ciphertext="Phase 1 plaintext or opaque ciphertext",
        nonce=None,
        created_at="2026-11-01T16:00:00+08:00",
        extensions={"schema_tag": "v2", "flags": [1, True]},
    )
    assert msg.id == msg_id
    assert msg.nonce is None
    assert msg.created_at == datetime(2026, 11, 1, 8, 0, 0, tzinfo=timezone.utc)
    assert msg.created_at.tzinfo == timezone.utc

    msg_z = MessageRecord.from_message_out(
        {
            "id": msg_id,
            "sender_id": alice_id,
            "recipient_id": bob_id,
            "ciphertext": "Phase 1 plaintext or opaque ciphertext",
            "nonce": None,
            "created_at": "2026-11-01T08:00:00Z",
            "schema_tag": "v2",
            "flags": [1, True],
        }
    )
    assert msg.content_equals(msg_z)

    # Naive timestamp must be rejected.
    with pytest.raises(ValidationError):
        MessageRecord(
            id=msg_id,
            sender_id=alice_id,
            recipient_id=bob_id,
            ciphertext="abc",
            nonce=None,
            created_at=datetime(2026, 11, 1, 8, 0, 0),
        )

    # Invalid UUID must be rejected.
    with pytest.raises(ValidationError):
        MessageRecord(
            id="not-a-uuid",
            sender_id=alice_id,
            recipient_id=bob_id,
            ciphertext="abc",
            nonce=None,
            created_at="2026-11-01T08:00:00Z",
        )

    # Non-finite JSON extension value must be rejected.
    with pytest.raises(ValidationError):
        MessageRecord(
            id=msg_id,
            sender_id=alice_id,
            recipient_id=bob_id,
            ciphertext="abc",
            nonce=None,
            created_at="2026-11-01T08:00:00Z",
            extensions={"bad": float("nan")},
        )


def test_extensions_distinguish_int_vs_bool_and_float(
    alice_id: uuid.UUID,
    bob_id: uuid.UUID,
) -> None:
    msg_id = uuid.uuid4()
    ts = datetime(2026, 11, 1, 8, 0, 0, tzinfo=timezone.utc)
    m_int = make_message(
        sender_id=alice_id,
        recipient_id=bob_id,
        message_id=msg_id,
        created_at=ts,
        extensions={"v": 1},
    )
    m_bool = make_message(
        sender_id=alice_id,
        recipient_id=bob_id,
        message_id=msg_id,
        created_at=ts,
        extensions={"v": True},
    )
    assert not m_int.content_equals(m_bool)
    assert m_int.differing_fields(m_bool) == ("extensions",)


def test_sqlite_snapshot_account_isolation_and_ordering(
    tmp_path: Path,
    alice_id: uuid.UUID,
    bob_id: uuid.UUID,
    charlie_id: uuid.UUID,
) -> None:
    db_file = tmp_path / "messages.db"
    m1 = make_message(sender_id=alice_id, recipient_id=bob_id, offset_seconds=20, ciphertext="second")
    m2 = make_message(
        sender_id=bob_id,
        recipient_id=alice_id,
        offset_seconds=10,
        ciphertext="first",
        nonce="bm9uY2UxMjM0NTY=",
        extensions={"seq": 7},
    )
    m_other = make_message(sender_id=bob_id, recipient_id=charlie_id, offset_seconds=5, ciphertext="other")

    with SQLiteMessageRepository(db_file) as repo:
        res_a = repo.save_messages(alice_id, [m1, m2])
        assert res_a.inserted == 2
        assert res_a.skipped == 0

        res_b = repo.save_messages(bob_id, [m_other])
        assert res_b.inserted == 1

        alice_snap = repo.snapshot_messages(alice_id)
        assert [m.id for m in alice_snap] == [m2.id, m1.id]
        assert alice_snap[0].extensions == {"seq": 7}

        bob_snap = repo.snapshot_messages(bob_id)
        assert [m.id for m in bob_snap] == [m_other.id]

        # Importing another user's message into Alice's scope must fail.
        with pytest.raises(AccountScopeError):
            repo.import_messages_atomic(alice_id, [m_other])


def test_sqlite_dedup_conflict_and_rollback(
    tmp_path: Path,
    alice_id: uuid.UUID,
    bob_id: uuid.UUID,
) -> None:
    db_file = tmp_path / "tx.db"
    m1 = make_message(sender_id=alice_id, recipient_id=bob_id, ciphertext="hello", offset_seconds=1)
    m2 = make_message(sender_id=alice_id, recipient_id=bob_id, ciphertext="world", offset_seconds=2)

    with SQLiteMessageRepository(db_file) as repo:
        repo.save_messages(alice_id, [m1])

        # Identical message is skipped; new message is inserted.
        res = repo.import_messages_atomic(alice_id, [m1, m2])
        assert res.inserted == 1
        assert res.skipped == 1
        assert len(repo.snapshot_messages(alice_id)) == 2

        # Same ID with differing content plus a brand new m3 must reject the whole batch.
        m1_tampered = make_message(
            sender_id=alice_id,
            recipient_id=bob_id,
            message_id=m1.id,
            ciphertext="tampered",
            created_at=m1.created_at,
        )
        m3 = make_message(sender_id=alice_id, recipient_id=bob_id, ciphertext="new", offset_seconds=3)
        with pytest.raises(MessageConflictError) as exc_info:
            repo.import_messages_atomic(alice_id, [m3, m1_tampered])
        assert exc_info.value.conflicts[0].message_id == m1.id
        assert exc_info.value.conflicts[0].differing_fields == ("ciphertext",)
        assert [m.id for m in repo.snapshot_messages(alice_id)] == [m1.id, m2.id]

        # Batch-internal conflicting duplicate must also be rejected cleanly.
        m4_a = make_message(sender_id=alice_id, recipient_id=bob_id, ciphertext="a", offset_seconds=4)
        m4_b = make_message(
            sender_id=alice_id,
            recipient_id=bob_id,
            message_id=m4_a.id,
            ciphertext="b",
            created_at=m4_a.created_at,
        )
        with pytest.raises(MessageConflictError) as internal_exc:
            repo.import_messages_atomic(alice_id, [m4_a, m4_b])
        assert internal_exc.value.conflicts[0].source == "duplicate_in_batch"
        assert len(repo.snapshot_messages(alice_id)) == 2


def test_sqlite_mid_transaction_error_rolls_back_and_does_not_swallow(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    alice_id: uuid.UUID,
    bob_id: uuid.UUID,
) -> None:
    db_file = tmp_path / "rollback.db"
    m1 = make_message(sender_id=alice_id, recipient_id=bob_id, offset_seconds=1)
    m2 = make_message(sender_id=alice_id, recipient_id=bob_id, offset_seconds=2)

    with SQLiteMessageRepository(db_file) as repo:
        original_insert = repo._insert_row
        calls = {"count": 0}

        def failing_insert(conn: sqlite3.Connection, owner_str: str, msg: MessageRecord) -> None:
            calls["count"] += 1
            if calls["count"] == 2:
                raise sqlite3.OperationalError("simulated disk I/O error")
            original_insert(conn, owner_str, msg)

        monkeypatch.setattr(repo, "_insert_row", failing_insert)

        with pytest.raises(RepositoryTransactionError):
            repo.import_messages_atomic(alice_id, [m1, m2])

        assert repo.snapshot_messages(alice_id) == []


def test_sqlite_same_second_microsecond_ordering(
    tmp_path: Path,
    alice_id: uuid.UUID,
    bob_id: uuid.UUID,
) -> None:
    db_file = tmp_path / "microseconds.db"
    ts_zero = datetime(2026, 11, 1, 8, 0, 0, 0, tzinfo=timezone.utc)
    ts_mid = datetime(2026, 11, 1, 8, 0, 0, 100, tzinfo=timezone.utc)
    ts_late = datetime(2026, 11, 1, 8, 0, 0, 500000, tzinfo=timezone.utc)

    # Give the zero-microsecond message a larger UUID so id tie-breaker does not mask timestamp order.
    m_zero = make_message(
        sender_id=alice_id,
        recipient_id=bob_id,
        message_id=uuid.UUID("ffffffff-ffff-4fff-8fff-ffffffffffff"),
        created_at=ts_zero,
        ciphertext="first",
    )
    m_mid = make_message(
        sender_id=alice_id,
        recipient_id=bob_id,
        message_id=uuid.UUID("11111111-1111-4111-8111-111111111111"),
        created_at=ts_mid,
        ciphertext="second",
    )
    m_late = make_message(
        sender_id=alice_id,
        recipient_id=bob_id,
        message_id=uuid.UUID("00000000-0000-4000-8000-000000000001"),
        created_at=ts_late,
        ciphertext="third",
    )

    with SQLiteMessageRepository(db_file) as repo:
        repo.save_messages(alice_id, [m_late, m_zero, m_mid])
        snap = repo.snapshot_messages(alice_id)
        assert [m.ciphertext for m in snap] == ["first", "second", "third"]

        # Verify SQLite's own ORDER BY created_at ASC matches chronological order.
        sql_rows = repo._conn.execute(
            "SELECT ciphertext FROM messages WHERE owner_id = ? ORDER BY created_at ASC, id ASC",
            (str(alice_id),),
        ).fetchall()
        assert [row["ciphertext"] for row in sql_rows] == ["first", "second", "third"]
