"""Standalone CLI demonstration for P4 Secure Data Recovery."""

from __future__ import annotations

import argparse
import base64
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Sequence

from client.recovery.adapters.aesgcm_cipher import AesGcmBackupCipher, InMemoryDemoKeyProvider
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.adapters.sqlite_repository import SQLiteMessageRepository
from client.recovery.backup import BackupManager
from client.recovery.errors import AuthorizationRequiredError
from client.recovery.models import AccountContext, MessageRecord
from client.recovery.recovery import RecoveryManager, RecoveryRequestManager


def _build_sample_messages(alice_id: uuid.UUID, bob_id: uuid.UUID) -> list[MessageRecord]:
    base_time = datetime(2026, 11, 1, 12, 0, 0, tzinfo=timezone.utc)
    nonce_b64 = base64.b64encode(os.urandom(12)).decode("ascii")
    return [
        MessageRecord(
            id=uuid.uuid4(),
            sender_id=alice_id,
            recipient_id=bob_id,
            ciphertext="Phase 1 plaintext-in-ciphertext sample",
            nonce=None,
            created_at=base_time,
        ),
        MessageRecord(
            id=uuid.uuid4(),
            sender_id=bob_id,
            recipient_id=alice_id,
            ciphertext=base64.b64encode(b"simulated-e2ee-ciphertext-payload-and-tag").decode("ascii"),
            nonce=nonce_b64,
            created_at=base_time + timedelta(seconds=15),
            extensions={"protocol_version": 2, "sender_device": "bob-phone-1"},
        ),
        MessageRecord(
            id=uuid.uuid4(),
            sender_id=alice_id,
            recipient_id=bob_id,
            ciphertext=base64.b64encode(b"follow-up-encrypted-blob").decode("ascii"),
            nonce=base64.b64encode(os.urandom(12)).decode("ascii"),
            created_at=base_time + timedelta(seconds=30),
        ),
    ]


def run_demo() -> int:
    """Execute an isolated end-to-end backup & same-device recovery demonstration."""
    print("=== P4 Secure Data Recovery CLI Demo (Standalone Core MVP) ===")
    print(
        "[Notice] Uses an ephemeral in-memory demo key only. "
        "It does NOT provide cross-process persistence or cross-device key transfer."
    )

    alice_id = uuid.uuid4()
    bob_id = uuid.uuid4()
    account = AccountContext(account_id=alice_id, device_id="alice-demo-device-1")
    sample_messages = _build_sample_messages(alice_id, bob_id)

    key_provider = InMemoryDemoKeyProvider()
    key_id = key_provider.create_ephemeral_key(alice_id, key_id="demo-ephemeral-key-v1")
    cipher = AesGcmBackupCipher()

    with tempfile.TemporaryDirectory(prefix="infosec_p4_demo_") as tmp_dir:
        tmp_path = Path(tmp_dir)
        source_db = tmp_path / "source_messages.db"
        target_db = tmp_path / "restored_messages.db"
        backup_dir = tmp_path / "backups"
        backup_ref = "alice_snapshot.enc.json"

        storage = LocalFileBackupStorage(backup_dir)

        with SQLiteMessageRepository(source_db) as source_repo:
            save_outcome = source_repo.save_messages(alice_id, sample_messages)
            original_snapshot = source_repo.snapshot_messages(alice_id)
            print(f"1. Seeded source SQLite DB: inserted={save_outcome.inserted} messages")

            backup_mgr = BackupManager(
                repository=source_repo,
                storage=storage,
                cipher=cipher,
                key_provider=key_provider,
            )
            backup_result = backup_mgr.create_backup(account, backup_ref, key_id=key_id)
            print(
                "2. Created encrypted backup: "
                f"backup_id={backup_result.backup_id}, key_id={backup_result.key_id}, "
                f"messages={backup_result.message_count}, bytes={backup_result.bytes_written}"
            )

        with SQLiteMessageRepository(target_db) as target_repo:
            print(f"3. Initialized empty recovery SQLite DB: rows={len(target_repo.snapshot_messages(alice_id))}")

            recovery_mgr = RecoveryManager(
                repository=target_repo,
                storage=storage,
                cipher=cipher,
                key_provider=key_provider,
            )
            request_mgr = RecoveryRequestManager()

            dry_result = recovery_mgr.restore_backup(account, backup_ref, dry_run=True)
            assert len(target_repo.snapshot_messages(alice_id)) == 0
            print(
                "4. Dry-run verification passed: "
                f"status={dry_result.status.value}, would_insert={dry_result.inserted}, "
                f"db_rows_after_dry_run={len(target_repo.snapshot_messages(alice_id))}"
            )

            req, first_restore = request_mgr.execute_same_device_restore(
                account, recovery_mgr, backup_ref
            )
            restored_snapshot = target_repo.snapshot_messages(alice_id)
            assert restored_snapshot == original_snapshot
            print(
                "5. Same-device restore completed: "
                f"request_status={req.status.value}, inserted={first_restore.inserted}, "
                f"skipped={first_restore.skipped}, conflicts={len(first_restore.conflicts)}"
            )
            print("6. Verified restored snapshot matches original snapshot byte-for-byte.")

            second_restore = recovery_mgr.restore_backup(account, backup_ref)
            assert second_restore.inserted == 0
            assert second_restore.skipped == len(original_snapshot)
            assert len(target_repo.snapshot_messages(alice_id)) == len(original_snapshot)
            print(
                "7. Repeat restore deduplication verified: "
                f"inserted={second_restore.inserted}, skipped={second_restore.skipped}, "
                f"conflicts={len(second_restore.conflicts)}"
            )

            cross_req = request_mgr.create_cross_device_request(
                account,
                target_device_id="alice-new-device-2",
                backup_ref=backup_ref,
            )
            try:
                request_mgr.authorize_request(cross_req.request_id)
            except AuthorizationRequiredError as exc:
                print(
                    "8. Cross-device request safely blocked without P3 authorizer: "
                    f"status={request_mgr.get_request(cross_req.request_id).status.value} ({exc})"
                )

    print("=== Demo finished cleanly (temporary directory removed) ===")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="python -m client.recovery.cli",
        description="P4 Secure Data Recovery CLI",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("demo", help="Run standalone backup & same-device recovery demo")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "demo":
        return run_demo()
    parser.print_help()
    return 1


if __name__ == "__main__":
    sys.exit(main())
