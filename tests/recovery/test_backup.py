"""M2 tests: Encrypted backup export, atomic storage, limits, and key non-leakage."""

from __future__ import annotations

import json
import logging
import os
import sqlite3
import uuid
from pathlib import Path

import pytest

from client.recovery.adapters.aesgcm_cipher import (
    AesGcmBackupCipher,
    InMemoryDemoKeyProvider,
    UnconfiguredBackupKeyProvider,
)
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.adapters.sqlite_repository import SQLiteMessageRepository
from client.recovery.backup import BackupManager
from client.recovery.errors import (
    BackupKeyError,
    BackupLimitError,
    BackupStorageError,
)
from client.recovery.models import (
    BACKUP_ALGORITHM,
    BACKUP_FORMAT_VERSION,
    AccountContext,
    BackupConfig,
    BackupEnvelope,
)
from tests.recovery.conftest import make_message


def test_cancel_after_staging_keeps_previous_backup(tmp_path: Path) -> None:
    target = tmp_path / "history.enc"
    target.write_bytes(b"previous")
    staged = []

    def revoked():
        staged.extend(path.read_bytes() for path in tmp_path.glob(".backup_tmp_*"))
        raise BackupKeyError("Authorization expired")

    storage = LocalFileBackupStorage(tmp_path, commit_guard=revoked)
    with pytest.raises(BackupStorageError):
        storage.write_atomic("history.enc", b"pending")
    assert staged == [b"pending"]
    assert target.read_bytes() == b"previous"
    assert list(tmp_path.iterdir()) == [target]


def test_backup_creates_versioned_encrypted_envelope_with_fresh_nonces(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    db_path = tmp_path / "alice.db"
    storage = LocalFileBackupStorage(tmp_path / "backups")
    key_provider = InMemoryDemoKeyProvider()
    key_id = key_provider.create_ephemeral_key(alice_account.account_id, key_id="k1")
    cipher = AesGcmBackupCipher()

    secret_phrase = "SUPER_SECRET_SAMPLE_CONTENT_NEVER_IN_CLEARTEXT"
    m1 = make_message(
        sender_id=alice_account.account_id,
        recipient_id=bob_id,
        ciphertext=secret_phrase,
        nonce=None,
    )

    with SQLiteMessageRepository(db_path) as repo:
        repo.save_messages(alice_account.account_id, [m1])
        mgr = BackupManager(repo, storage, cipher=cipher, key_provider=key_provider)

        res1 = mgr.create_backup(alice_account, "snap1.enc")
        res2 = mgr.create_backup(alice_account, "snap2.enc")

    raw1 = storage.read_bytes("snap1.enc")
    raw2 = storage.read_bytes("snap2.enc")

    assert secret_phrase.encode("utf-8") not in raw1
    assert str(m1.id).encode("utf-8") not in raw1

    env1 = BackupEnvelope.from_bytes(raw1)
    env2 = BackupEnvelope.from_bytes(raw2)
    assert env1.header.format_version == BACKUP_FORMAT_VERSION
    assert env1.header.algorithm == BACKUP_ALGORITHM
    assert env1.header.key_id == key_id
    assert env1.header.owner_id == alice_account.account_id
    assert env1.nonce != env2.nonce
    assert res1.message_count == 1
    assert res1.bytes_written == len(raw1)

    # Verify AAD binds header metadata and decrypts properly.
    raw_key = key_provider.get_backup_key(alice_account.account_id, key_id)
    plaintext = cipher.decrypt(
        raw_key,
        env1.nonce,
        env1.ciphertext,
        aad=env1.header.canonical_aad_bytes(),
    )
    payload = json.loads(plaintext.decode("utf-8"))
    assert payload["message_count"] == 1
    assert payload["messages"][0]["ciphertext"] == secret_phrase


def test_backup_rejects_unconfigured_or_invalid_key(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage = LocalFileBackupStorage(tmp_path / "backups")
    with SQLiteMessageRepository(tmp_path / "alice.db") as repo:
        repo.save_messages(
            alice_account.account_id,
            [make_message(sender_id=alice_account.account_id, recipient_id=bob_id)],
        )

        # Default UnconfiguredBackupKeyProvider must fail explicitly, never auto-generate a key.
        mgr_default = BackupManager(repo, storage)
        with pytest.raises(BackupKeyError):
            mgr_default.create_backup(alice_account, "unconfigured.enc")
        assert not storage.exists("unconfigured.enc")

        # Short key (not 256-bit) must also fail.
        bad_provider = InMemoryDemoKeyProvider()
        with pytest.raises(BackupKeyError):
            bad_provider.register_key(alice_account.account_id, "short", b"too-short")


def test_atomic_write_failure_preserves_previous_backup_and_cleans_temp_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    backup_dir = tmp_path / "backups"
    storage = LocalFileBackupStorage(backup_dir)
    key_provider = InMemoryDemoKeyProvider()
    key_provider.create_ephemeral_key(alice_account.account_id, key_id="k1")

    with SQLiteMessageRepository(tmp_path / "alice.db") as repo:
        m1 = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, ciphertext="v1")
        repo.save_messages(alice_account.account_id, [m1])
        mgr = BackupManager(repo, storage, key_provider=key_provider)
        mgr.create_backup(alice_account, "latest.enc")
        original_bytes = storage.read_bytes("latest.enc")

        # Add second message, then inject write failure during atomic replace.
        m2 = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, ciphertext="v2")
        repo.save_messages(alice_account.account_id, [m2])

        def fail_replace(temp_path: Path, target_path: Path) -> None:
            raise OSError("simulated atomic replace failure")

        monkeypatch.setattr(storage, "_replace_file", fail_replace)
        with pytest.raises(BackupStorageError):
            mgr.create_backup(alice_account, "latest.enc")

        # Original valid backup remains intact and no .tmp files remain.
        assert storage.read_bytes("latest.enc") == original_bytes
        leftover_tmps = [p for p in backup_dir.iterdir() if p.name.endswith(".tmp")]
        assert leftover_tmps == []


def test_storage_rejects_path_traversal_and_absolute_paths(tmp_path: Path) -> None:
    storage = LocalFileBackupStorage(tmp_path / "backups")
    for unsafe_ref in ["../escape.enc", "..\\escape.enc", "/abs/path.enc", "sub/../../escape.enc", ""]:
        with pytest.raises(BackupStorageError):
            storage.write_atomic(unsafe_ref, b"{}")


def test_backup_limits_enforced(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage = LocalFileBackupStorage(tmp_path / "backups")
    key_provider = InMemoryDemoKeyProvider()
    key_provider.create_ephemeral_key(alice_account.account_id, key_id="k1")

    with SQLiteMessageRepository(tmp_path / "alice.db") as repo:
        msgs = [
            make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=i)
            for i in range(3)
        ]
        repo.save_messages(alice_account.account_id, msgs)

        mgr_msg_limit = BackupManager(
            repo,
            storage,
            key_provider=key_provider,
            config=BackupConfig(max_messages=2),
        )
        with pytest.raises(BackupLimitError):
            mgr_msg_limit.create_backup(alice_account, "too_many.enc")
        assert not storage.exists("too_many.enc")

        mgr_byte_limit = BackupManager(
            repo,
            storage,
            key_provider=key_provider,
            config=BackupConfig(max_backup_bytes=200),
        )
        with pytest.raises(BackupLimitError):
            mgr_byte_limit.create_backup(alice_account, "too_big.enc")
        assert not storage.exists("too_big.enc")


def test_key_material_never_leaks_into_backup_sqlite_repr_errors_or_logs(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    caplog.set_level(logging.DEBUG)
    raw_key = os.urandom(32)
    key_hex = raw_key.hex()
    import base64

    key_b64 = base64.b64encode(raw_key).decode("ascii")

    db_path = tmp_path / "alice.db"
    storage = LocalFileBackupStorage(tmp_path / "backups")
    key_provider = InMemoryDemoKeyProvider()
    key_provider.register_key(alice_account.account_id, "leak-check-key", raw_key)

    with SQLiteMessageRepository(db_path) as repo:
        repo.save_messages(
            alice_account.account_id,
            [make_message(sender_id=alice_account.account_id, recipient_id=bob_id)],
        )
        mgr = BackupManager(repo, storage, key_provider=key_provider)
        mgr.create_backup(alice_account, "leak_check.enc")

    backup_bytes = storage.read_bytes("leak_check.enc")
    sqlite_bytes = db_path.read_bytes()
    provider_repr = repr(key_provider)

    for artifact in (backup_bytes, sqlite_bytes):
        assert raw_key not in artifact
        assert key_hex.encode("ascii") not in artifact
        assert key_b64.encode("ascii") not in artifact

    assert key_hex not in provider_repr
    assert key_b64 not in provider_repr
    assert key_hex not in caplog.text
    assert key_b64 not in caplog.text

    # Trigger a key error and ensure key material is absent from exception text.
    with pytest.raises(BackupKeyError) as exc_info:
        key_provider.get_backup_key(alice_account.account_id, "missing-key")
    assert key_hex not in str(exc_info.value)
    assert key_b64 not in str(exc_info.value)

    # Confirm SQLite table has no key columns.
    conn = sqlite3.connect(db_path)
    cols = {row[1] for row in conn.execute("PRAGMA table_info(messages)").fetchall()}
    conn.close()
    assert "key" not in cols
    assert "backup_key" not in cols
