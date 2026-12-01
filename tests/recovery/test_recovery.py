"""M3 tests: Backup restoration, verification, dry-run, tampering, conflicts, and rollback."""

from __future__ import annotations

import base64
import json
import sqlite3
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

from client.recovery.adapters.aesgcm_cipher import (
    AesGcmBackupCipher,
    InMemoryDemoKeyProvider,
)
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.adapters.sqlite_repository import SQLiteMessageRepository
from client.recovery.backup import BackupManager
from client.recovery.errors import (
    AccountScopeError,
    BackupCryptoError,
    BackupFormatError,
    BackupKeyError,
    BackupLimitError,
    MessageConflictError,
    RepositoryTransactionError,
)
from client.recovery.models import (
    BACKUP_FORMAT_VERSION,
    AccountContext,
    BackupConfig,
    BackupEnvelope,
    BackupHeader,
    RecoveryStatus,
    canonical_json_bytes,
    format_timestamp_utc,
)
from client.recovery.recovery import RecoveryManager
from tests.recovery.conftest import make_message


def _create_sample_backup(
    tmp_path: Path,
    account: AccountContext,
    bob_id: uuid.UUID,
) -> tuple[LocalFileBackupStorage, InMemoryDemoKeyProvider, list]:
    storage = LocalFileBackupStorage(tmp_path / "backups")
    key_provider = InMemoryDemoKeyProvider()
    key_provider.create_ephemeral_key(account.account_id, key_id="k1")

    msgs = [
        make_message(
            sender_id=account.account_id,
            recipient_id=bob_id,
            ciphertext="msg-one",
            nonce=None,
            offset_seconds=1,
        ),
        make_message(
            sender_id=bob_id,
            recipient_id=account.account_id,
            ciphertext="msg-two",
            nonce="bm9uY2VfdHdvX2Ix",
            offset_seconds=2,
            extensions={"seq": 42},
        ),
    ]
    with SQLiteMessageRepository(tmp_path / "src.db") as src_repo:
        src_repo.save_messages(account.account_id, msgs)
        BackupManager(src_repo, storage, key_provider=key_provider).create_backup(account, "backup.enc")
    return storage, key_provider, msgs


def test_restore_into_empty_and_existing_db_dry_run_and_repeat_dedup(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage, key_provider, backed_up_msgs = _create_sample_backup(tmp_path, alice_account, bob_id)

    # 1. Empty DB: dry_run leaves DB untouched, then real restore imports all, repeat skips all.
    with SQLiteMessageRepository(tmp_path / "empty_target.db") as empty_repo:
        recovery = RecoveryManager(empty_repo, storage, key_provider=key_provider)

        dry = recovery.restore_backup(alice_account, "backup.enc", dry_run=True)
        assert dry.status == RecoveryStatus.DRY_RUN_SUCCEEDED
        assert dry.dry_run is True
        assert dry.inserted == 2
        assert dry.skipped == 0
        assert empty_repo.snapshot_messages(alice_account.account_id) == []

        res1 = recovery.restore_backup(alice_account, "backup.enc")
        assert res1.status == RecoveryStatus.SUCCEEDED
        assert res1.inserted == 2
        assert res1.skipped == 0
        assert empty_repo.snapshot_messages(alice_account.account_id) == backed_up_msgs

        res2 = recovery.restore_backup(alice_account, "backup.enc")
        assert res2.inserted == 0
        assert res2.skipped == 2
        assert empty_repo.snapshot_messages(alice_account.account_id) == backed_up_msgs

    # 2. DB with existing messages (including one overlapping and one local-only message not in backup).
    local_only = make_message(
        sender_id=alice_account.account_id,
        recipient_id=bob_id,
        ciphertext="local-newer-message",
        offset_seconds=99,
    )
    with SQLiteMessageRepository(tmp_path / "merged_target.db") as merged_repo:
        merged_repo.save_messages(alice_account.account_id, [backed_up_msgs[0], local_only])
        recovery = RecoveryManager(merged_repo, storage, key_provider=key_provider)

        merged_res = recovery.restore_backup(alice_account, "backup.enc")
        assert merged_res.inserted == 1
        assert merged_res.skipped == 1
        final_ids = {m.id for m in merged_repo.snapshot_messages(alice_account.account_id)}
        assert final_ids == {backed_up_msgs[0].id, backed_up_msgs[1].id, local_only.id}


def test_restore_rejects_missing_or_wrong_key(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage, _key_provider, _msgs = _create_sample_backup(tmp_path, alice_account, bob_id)

    with SQLiteMessageRepository(tmp_path / "target.db") as target_repo:
        # Unconfigured provider -> BackupKeyError
        with pytest.raises(BackupKeyError):
            RecoveryManager(target_repo, storage).restore_backup(alice_account, "backup.enc")

        # Wrong 32-byte key under the same key_id -> BackupCryptoError (GCM InvalidTag)
        wrong_provider = InMemoryDemoKeyProvider()
        wrong_provider.create_ephemeral_key(alice_account.account_id, key_id="k1")
        with pytest.raises(BackupCryptoError):
            RecoveryManager(target_repo, storage, key_provider=wrong_provider).restore_backup(
                alice_account, "backup.enc"
            )
        assert target_repo.snapshot_messages(alice_account.account_id) == []


def test_restore_rejects_tampered_header_nonce_ciphertext_or_tag(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage, key_provider, _msgs = _create_sample_backup(tmp_path, alice_account, bob_id)
    original_obj = json.loads(storage.read_bytes("backup.enc").decode("utf-8"))

    # Tamper header field (owner_id or created_at or backup_id)
    tampered_header = dict(original_obj)
    tampered_header["backup_id"] = str(uuid.uuid4())
    storage.write_atomic("tamper_header.enc", canonical_json_bytes(tampered_header))

    # Tamper nonce
    nonce_raw = bytearray(base64.b64decode(original_obj["nonce"]))
    nonce_raw[0] ^= 0xFF
    tampered_nonce = dict(original_obj)
    tampered_nonce["nonce"] = base64.b64encode(bytes(nonce_raw)).decode("ascii")
    storage.write_atomic("tamper_nonce.enc", canonical_json_bytes(tampered_nonce))

    # Tamper ciphertext body (first byte)
    ct_raw = bytearray(base64.b64decode(original_obj["ciphertext"]))
    ct_raw[0] ^= 0xFF
    tampered_ct = dict(original_obj)
    tampered_ct["ciphertext"] = base64.b64encode(bytes(ct_raw)).decode("ascii")
    storage.write_atomic("tamper_ct.enc", canonical_json_bytes(tampered_ct))

    # Tamper GCM authentication tag (last byte)
    tag_raw = bytearray(base64.b64decode(original_obj["ciphertext"]))
    tag_raw[-1] ^= 0xFF
    tampered_tag = dict(original_obj)
    tampered_tag["ciphertext"] = base64.b64encode(bytes(tag_raw)).decode("ascii")
    storage.write_atomic("tamper_tag.enc", canonical_json_bytes(tampered_tag))

    with SQLiteMessageRepository(tmp_path / "target.db") as target_repo:
        recovery = RecoveryManager(target_repo, storage, key_provider=key_provider)
        for ref in ("tamper_header.enc", "tamper_nonce.enc", "tamper_ct.enc", "tamper_tag.enc"):
            with pytest.raises(BackupCryptoError):
                recovery.restore_backup(alice_account, ref)
        assert target_repo.snapshot_messages(alice_account.account_id) == []


def test_restore_rejects_invalid_json_base64_unknown_version_and_truncated_files(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage, key_provider, _msgs = _create_sample_backup(tmp_path, alice_account, bob_id)
    valid_bytes = storage.read_bytes("backup.enc")
    valid_obj = json.loads(valid_bytes.decode("utf-8"))

    storage.write_atomic("invalid_json.enc", b"{not-json")
    storage.write_atomic("truncated.enc", valid_bytes[: len(valid_bytes) // 2])

    bad_b64 = dict(valid_obj)
    bad_b64["ciphertext"] = "!!!not-base64!!!"
    storage.write_atomic("bad_b64.enc", canonical_json_bytes(bad_b64))

    unknown_ver = dict(valid_obj)
    unknown_ver["format_version"] = 999
    storage.write_atomic("unknown_ver.enc", canonical_json_bytes(unknown_ver))

    extra_field = dict(valid_obj)
    extra_field["output_path"] = "/etc/passwd"
    storage.write_atomic("extra_field.enc", canonical_json_bytes(extra_field))

    with SQLiteMessageRepository(tmp_path / "target.db") as target_repo:
        recovery = RecoveryManager(target_repo, storage, key_provider=key_provider)
        for ref in ("invalid_json.enc", "truncated.enc", "bad_b64.enc", "unknown_ver.enc", "extra_field.enc"):
            with pytest.raises(BackupFormatError):
                recovery.restore_backup(alice_account, ref)


def test_restore_rejects_size_and_message_count_limits(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage, key_provider, _msgs = _create_sample_backup(tmp_path, alice_account, bob_id)
    with SQLiteMessageRepository(tmp_path / "target.db") as target_repo:
        with pytest.raises(BackupLimitError):
            RecoveryManager(
                target_repo,
                storage,
                key_provider=key_provider,
                config=BackupConfig(max_backup_bytes=64),
            ).restore_backup(alice_account, "backup.enc")

        with pytest.raises(BackupLimitError):
            RecoveryManager(
                target_repo,
                storage,
                key_provider=key_provider,
                config=BackupConfig(max_messages=1),
            ).restore_backup(alice_account, "backup.enc")
        assert target_repo.snapshot_messages(alice_account.account_id) == []


def test_restore_rejects_owner_mismatch_and_out_of_scope_messages(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_account: AccountContext,
    bob_id: uuid.UUID,
    charlie_id: uuid.UUID,
) -> None:
    storage, key_provider, _msgs = _create_sample_backup(tmp_path, alice_account, bob_id)

    # Bob does not have Alice's key -> BackupKeyError.
    with SQLiteMessageRepository(tmp_path / "bob.db") as bob_repo:
        with pytest.raises(BackupKeyError):
            RecoveryManager(bob_repo, storage, key_provider=key_provider).restore_backup(
                bob_account, "backup.enc"
            )

        # Even if Bob somehow possessed the same key material under k1, owner check rejects it.
        alice_raw_key = key_provider.get_backup_key(alice_account.account_id, "k1")
        key_provider.register_key(bob_account.account_id, "k1", alice_raw_key)
        with pytest.raises(AccountScopeError):
            RecoveryManager(bob_repo, storage, key_provider=key_provider).restore_backup(
                bob_account, "backup.enc"
            )
        assert bob_repo.snapshot_messages(bob_account.account_id) == []

    # Craft a valid encrypted backup under Alice's owner_id containing a Bob<->Charlie message.
    cipher = AesGcmBackupCipher()
    alice_key = key_provider.get_backup_key(alice_account.account_id, "k1")
    created_at = datetime(2026, 11, 2, 0, 0, 0, tzinfo=timezone.utc)
    backup_id = uuid.uuid4()
    header = BackupHeader(
        format_version=BACKUP_FORMAT_VERSION,
        algorithm=cipher.algorithm,
        backup_id=backup_id,
        owner_id=alice_account.account_id,
        created_at=created_at,
        key_id="k1",
    )
    bad_msg = make_message(sender_id=bob_id, recipient_id=charlie_id)
    payload = canonical_json_bytes(
        {
            "format_version": BACKUP_FORMAT_VERSION,
            "backup_id": str(backup_id),
            "owner_id": str(alice_account.account_id),
            "created_at": format_timestamp_utc(created_at),
            "message_count": 1,
            "messages": [bad_msg.to_dict()],
        }
    )
    nonce, ct = cipher.encrypt(alice_key, payload, aad=header.canonical_aad_bytes())
    storage.write_atomic(
        "out_of_scope_msg.enc",
        BackupEnvelope.from_raw_crypto(header, nonce, ct).to_bytes(),
    )

    with SQLiteMessageRepository(tmp_path / "alice_target.db") as alice_repo:
        with pytest.raises(AccountScopeError):
            RecoveryManager(alice_repo, storage, key_provider=key_provider).restore_backup(
                alice_account, "out_of_scope_msg.enc"
            )
        assert alice_repo.snapshot_messages(alice_account.account_id) == []


def test_restore_rejects_local_conflict_and_internal_backup_duplicate_conflict(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage, key_provider, msgs = _create_sample_backup(tmp_path, alice_account, bob_id)

    # Local repository conflict rejects whole batch.
    conflicting_local = make_message(
        sender_id=alice_account.account_id,
        recipient_id=bob_id,
        message_id=msgs[0].id,
        ciphertext="different-local-ciphertext",
        created_at=msgs[0].created_at,
    )
    with SQLiteMessageRepository(tmp_path / "conflict.db") as repo:
        repo.save_messages(alice_account.account_id, [conflicting_local])
        with pytest.raises(MessageConflictError):
            RecoveryManager(repo, storage, key_provider=key_provider).restore_backup(
                alice_account, "backup.enc"
            )
        # Second message from backup must NOT be inserted.
        assert repo.snapshot_messages(alice_account.account_id) == [conflicting_local]

    # Backup containing two entries with same ID and differing contents must be rejected.
    cipher = AesGcmBackupCipher()
    alice_key = key_provider.get_backup_key(alice_account.account_id, "k1")
    created_at = datetime(2026, 11, 2, 1, 0, 0, tzinfo=timezone.utc)
    backup_id = uuid.uuid4()
    header = BackupHeader(
        format_version=BACKUP_FORMAT_VERSION,
        algorithm=cipher.algorithm,
        backup_id=backup_id,
        owner_id=alice_account.account_id,
        created_at=created_at,
        key_id="k1",
    )
    dup_a = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, ciphertext="A")
    dup_b = make_message(
        sender_id=alice_account.account_id,
        recipient_id=bob_id,
        message_id=dup_a.id,
        ciphertext="B",
        created_at=dup_a.created_at,
    )
    payload = canonical_json_bytes(
        {
            "format_version": BACKUP_FORMAT_VERSION,
            "backup_id": str(backup_id),
            "owner_id": str(alice_account.account_id),
            "created_at": format_timestamp_utc(created_at),
            "message_count": 2,
            "messages": [dup_a.to_dict(), dup_b.to_dict()],
        }
    )
    nonce, ct = cipher.encrypt(alice_key, payload, aad=header.canonical_aad_bytes())
    storage.write_atomic(
        "internal_conflict.enc",
        BackupEnvelope.from_raw_crypto(header, nonce, ct).to_bytes(),
    )

    with SQLiteMessageRepository(tmp_path / "clean.db") as clean_repo:
        with pytest.raises(MessageConflictError) as exc_info:
            RecoveryManager(clean_repo, storage, key_provider=key_provider).restore_backup(
                alice_account, "internal_conflict.enc"
            )
        assert exc_info.value.conflicts[0].source == "duplicate_in_batch"
        assert clean_repo.snapshot_messages(alice_account.account_id) == []


def test_restore_mid_write_failure_rolls_back_completely(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage, key_provider, msgs = _create_sample_backup(tmp_path, alice_account, bob_id)
    pre_existing = make_message(
        sender_id=alice_account.account_id,
        recipient_id=bob_id,
        ciphertext="existing-before-restore",
        offset_seconds=50,
    )

    with SQLiteMessageRepository(tmp_path / "target.db") as repo:
        repo.save_messages(alice_account.account_id, [pre_existing])
        original_insert = repo._insert_row
        calls = {"count": 0}

        def fail_second_row(conn: sqlite3.Connection, owner_str: str, msg) -> None:
            calls["count"] += 1
            if calls["count"] == 2:
                raise sqlite3.OperationalError("simulated mid-restore DB crash")
            original_insert(conn, owner_str, msg)

        monkeypatch.setattr(repo, "_insert_row", fail_second_row)
        with pytest.raises(RepositoryTransactionError):
            RecoveryManager(repo, storage, key_provider=key_provider).restore_backup(
                alice_account, "backup.enc"
            )

        assert repo.snapshot_messages(alice_account.account_id) == [pre_existing]
        assert msgs[0].id not in {m.id for m in repo.snapshot_messages(alice_account.account_id)}
