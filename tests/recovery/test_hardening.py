"""Regression tests for review findings: error contract, sync robustness, and path safety."""

from __future__ import annotations

import json
import os
import uuid
from datetime import datetime, timezone
from pathlib import Path

import pytest

from client.recovery.adapters import local_storage as local_storage_module
from client.recovery.adapters.aesgcm_cipher import AesGcmBackupCipher, InMemoryDemoKeyProvider
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.adapters.sqlite_repository import SQLiteMessageRepository
from client.recovery.backup import BackupManager
from client.recovery.errors import (
    BackupFormatError,
    BackupStorageError,
    MessageConflictError,
    RecoveryError,
    SyncError,
    ValidationError,
)
from client.recovery.models import (
    BACKUP_ALGORITHM,
    BACKUP_FORMAT_VERSION,
    AccountContext,
    BackupEnvelope,
    BackupHeader,
    MessageRecord,
    RemoteMessagePage,
    canonical_json_bytes,
    format_timestamp_utc,
    normalize_timestamp,
)
from client.recovery.recovery import RecoveryManager
from client.recovery.sync import RecentMessagesOnlySource, SyncManager
from tests.recovery.conftest import FakeRemoteMessageSource, make_message

# ---------------------------------------------------------------------------
# 1. Untrusted envelope / payload parsing must only raise RecoveryError subclasses
# ---------------------------------------------------------------------------


def _valid_envelope_obj(tmp_path: Path, account: AccountContext, bob_id: uuid.UUID):
    storage = LocalFileBackupStorage(tmp_path / "backups")
    key_provider = InMemoryDemoKeyProvider()
    key_provider.create_ephemeral_key(account.account_id, key_id="k1")
    with SQLiteMessageRepository(tmp_path / "src.db") as repo:
        repo.save_messages(
            account.account_id,
            [make_message(sender_id=account.account_id, recipient_id=bob_id)],
        )
        BackupManager(repo, storage, key_provider=key_provider).create_backup(account, "backup.enc")
    obj = json.loads(storage.read_bytes("backup.enc").decode("utf-8"))
    return storage, key_provider, obj


@pytest.mark.parametrize(
    "mutate",
    [
        pytest.param(lambda o: b'{"format_version": ' + b"9" * 5000 + b"}", id="huge-int"),
        pytest.param(lambda o: b"[" * 200_000, id="deep-nesting"),
        pytest.param(
            lambda o: canonical_json_bytes({**o, "created_at": "0001-01-01T00:00:00+01:00"}),
            id="timestamp-underflow",
        ),
        pytest.param(
            lambda o: canonical_json_bytes({**o, "created_at": "9999-12-31T23:59:59-01:00"}),
            id="timestamp-overflow",
        ),
        pytest.param(lambda o: b"\xff\xfe\x00", id="not-utf8"),
        pytest.param(lambda o: canonical_json_bytes({**o, "key_id": ["k1"]}), id="key-id-list"),
    ],
)
def test_malformed_envelope_raises_backup_format_error(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
    mutate,
) -> None:
    storage, key_provider, obj = _valid_envelope_obj(tmp_path, alice_account, bob_id)
    raw = mutate(obj)

    with pytest.raises(BackupFormatError):
        BackupEnvelope.from_bytes(raw)

    storage.write_atomic("malformed.enc", raw)
    with SQLiteMessageRepository(":memory:") as repo:
        with pytest.raises(BackupFormatError):
            RecoveryManager(repo, storage, key_provider=key_provider).restore_backup(
                alice_account, "malformed.enc", dry_run=True
            )


@pytest.mark.parametrize(
    "plaintext",
    [
        pytest.param(b'{"format_version": ' + b"9" * 5000 + b"}", id="huge-int"),
        pytest.param(b"[" * 200_000, id="deep-nesting"),
    ],
)
def test_malformed_authenticated_payload_raises_backup_format_error(
    tmp_path: Path,
    alice_account: AccountContext,
    plaintext: bytes,
) -> None:
    storage = LocalFileBackupStorage(tmp_path / "backups")
    key_provider = InMemoryDemoKeyProvider()
    key_provider.create_ephemeral_key(alice_account.account_id, key_id="k1")
    header = BackupHeader(
        format_version=BACKUP_FORMAT_VERSION,
        algorithm=BACKUP_ALGORITHM,
        backup_id=uuid.uuid4(),
        owner_id=alice_account.account_id,
        created_at=datetime(2026, 11, 1, tzinfo=timezone.utc),
        key_id="k1",
    )
    key = key_provider.get_backup_key(alice_account.account_id, "k1")
    nonce, ciphertext = AesGcmBackupCipher().encrypt(key, plaintext, aad=header.canonical_aad_bytes())
    storage.write_atomic(
        "payload.enc", BackupEnvelope.from_raw_crypto(header, nonce, ciphertext).to_bytes()
    )

    with SQLiteMessageRepository(":memory:") as repo:
        with pytest.raises(BackupFormatError):
            RecoveryManager(repo, storage, key_provider=key_provider).restore_backup(
                alice_account, "payload.enc", dry_run=True
            )


def test_timestamp_and_json_helpers_raise_validation_error() -> None:
    with pytest.raises(ValidationError):
        normalize_timestamp("0001-01-01T00:00:00+01:00")
    with pytest.raises(ValidationError):
        normalize_timestamp("9999-12-31T23:59:59-01:00")
    with pytest.raises(ValidationError):
        canonical_json_bytes({"ciphertext": "\ud800"})
    # Sanity: a normal timestamp still round-trips.
    assert format_timestamp_utc(normalize_timestamp("2026-11-01T16:00:00+08:00")) == (
        "2026-11-01T08:00:00.000000Z"
    )


# ---------------------------------------------------------------------------
# 2. RemoteMessagePage materialization and SyncManager page validation
# ---------------------------------------------------------------------------


def test_remote_page_generator_is_materialized_and_imported(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    msgs = [
        make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=i)
        for i in range(3)
    ]
    page = RemoteMessagePage(messages=(m for m in msgs), next_cursor="c1", has_more=False)
    assert isinstance(page.messages, tuple)
    assert len(page.messages) == 3

    source = FakeRemoteMessageSource({None: page})
    with SQLiteMessageRepository(tmp_path / "gen.db") as repo:
        result = SyncManager(repo, source).sync(alice_account)
        assert result.inserted == 3
        assert len(repo.snapshot_messages(alice_account.account_id)) == 3
        cp = repo.get_sync_checkpoint(alice_account.account_id, source.source_name)
        assert cp is not None and cp.cursor == "c1"


@pytest.mark.parametrize(
    "kwargs",
    [
        pytest.param({"has_more": "false"}, id="has_more-str"),
        pytest.param({"has_more": 0}, id="has_more-int"),
        pytest.param({"next_cursor": 123}, id="cursor-int"),
        pytest.param({"is_complete_history": "yes"}, id="complete-str"),
        pytest.param({"messages": None}, id="messages-none"),
        pytest.param({"messages": "abc"}, id="messages-str"),
    ],
)
def test_remote_page_rejects_bad_field_types(kwargs) -> None:
    base = {"messages": (), "next_cursor": None, "has_more": False}
    base.update(kwargs)
    with pytest.raises(ValidationError):
        RemoteMessagePage(**base)


def test_sync_rejects_has_more_without_next_cursor_after_first_page(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    m1 = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=1)
    m2 = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=2)
    source = FakeRemoteMessageSource(
        {
            None: RemoteMessagePage(messages=(m1,), next_cursor="c1", has_more=True),
            "c1": RemoteMessagePage(messages=(m2,), next_cursor=None, has_more=True),
        }
    )
    with SQLiteMessageRepository(tmp_path / "reset.db") as repo:
        with pytest.raises(SyncError):
            SyncManager(repo, source).sync(alice_account)
        # Checkpoint must not be reset back to None (which would restart from scratch).
        cp = repo.get_sync_checkpoint(alice_account.account_id, source.source_name)
        assert cp is not None and cp.cursor == "c1"
        assert source.calls == [None, "c1"]


# ---------------------------------------------------------------------------
# 3. Backend adding new MessageOut fields must not deadlock sync
# ---------------------------------------------------------------------------


def _message_out(msg, **extra):
    return {
        "id": str(msg.id),
        "sender_id": str(msg.sender_id),
        "recipient_id": str(msg.recipient_id),
        "ciphertext": msg.ciphertext,
        "nonce": msg.nonce,
        "created_at": format_timestamp_utc(msg.created_at),
        **extra,
    }


def test_sync_tolerates_backend_adding_new_fields(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    old = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=1)
    new = make_message(sender_id=bob_id, recipient_id=alice_account.account_id, offset_seconds=2)
    backend_rows = [_message_out(old)]

    source = RecentMessagesOnlySource(bob_id, lambda owner, peer: list(backend_rows))
    with SQLiteMessageRepository(tmp_path / "drift.db") as repo:
        sync_mgr = SyncManager(repo, source)
        first = sync_mgr.sync(alice_account)
        assert first.inserted == 1

        # P1 deploys a schema change: MessageOut gains `device_id`; a new message arrives.
        backend_rows[:] = [
            _message_out(old, device_id="dev-a"),
            _message_out(new, device_id="dev-b"),
        ]
        for _ in range(2):  # repeated syncs must keep working, not fail forever
            result = sync_mgr.sync(alice_account)
            assert result.completed is True

        assert result.extensions_divergent == (old.id,)
        stored = {m.id: m for m in repo.snapshot_messages(alice_account.account_id)}
        assert set(stored) == {old.id, new.id}
        # Local copy of the already-synced message is kept (first-write-wins for extensions).
        assert stored[old.id].extensions == {}
        # Newly inserted messages keep the new field.
        assert stored[new.id].extensions == {"device_id": "dev-b"}


def test_sync_still_rejects_core_field_conflicts(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    old = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=1)
    backend_rows = [_message_out(old)]
    source = RecentMessagesOnlySource(bob_id, lambda owner, peer: list(backend_rows))
    with SQLiteMessageRepository(tmp_path / "core.db") as repo:
        SyncManager(repo, source).sync(alice_account)
        tampered = _message_out(old, device_id="dev-a")
        tampered["ciphertext"] = "server-rewrote-this"
        backend_rows[:] = [tampered]
        with pytest.raises(MessageConflictError) as exc_info:
            SyncManager(repo, source).sync(alice_account)
        assert set(exc_info.value.conflicts[0].differing_fields) == {"ciphertext", "extensions"}


# ---------------------------------------------------------------------------
# 4. LocalFileBackupStorage path safety
# ---------------------------------------------------------------------------

BS = "\\"

UNSAFE_REFS = [
    "",
    ".",
    "..",
    "...",
    "../escape.enc",
    f"..{BS}escape.enc",
    "/abs/path.enc",
    f"{BS}Windows{BS}x",
    "C:foo",
    "c:/x.enc",
    f"{BS}{BS}server{BS}share{BS}x",
    f"{BS}{BS}?{BS}C:{BS}x",
    "sub/x.enc",
    "a//b",
    "./x",
    "x.enc.",
    "x.enc ",
    " x.enc",
    "X.ENC",
    "x.enc:hidden",
    "x.enc::$DATA",
    "nul",
    "NUL",
    "con",
    "com1",
    "lpt9.enc",
    "nul.enc",
    "aux.tar.gz",
    ".backup_tmp_abc.tmp",
    ".hidden",
    "x\ty",
    "x\x00y",
    "a?b",
    "a*b",
    "a" * 129,
    "備份.enc",
]


@pytest.mark.parametrize("ref", UNSAFE_REFS)
def test_storage_rejects_unsafe_refs_for_all_operations(tmp_path: Path, ref: str) -> None:
    storage = LocalFileBackupStorage(tmp_path / "store")
    with pytest.raises(BackupStorageError):
        storage.resolve_safe_path(ref)
    with pytest.raises(BackupStorageError):
        storage.write_atomic(ref, b"data")
    with pytest.raises(BackupStorageError):
        storage.read_bytes(ref)
    with pytest.raises(BackupStorageError):
        storage.exists(ref)
    # Nothing may be created anywhere under tmp_path besides the empty store directory.
    assert [p for p in tmp_path.rglob("*") if p != storage.base_dir] == []


@pytest.mark.parametrize(
    "ref", ["backup.enc", "alice-latest.enc", "alice_snapshot.enc.json", "a", "0", "nul-backup.enc", "a" * 128]
)
def test_storage_accepts_plain_names(tmp_path: Path, ref: str) -> None:
    storage = LocalFileBackupStorage(tmp_path / "store")
    assert storage.resolve_safe_path(ref) == storage.base_dir / ref
    assert storage.exists(ref) is False
    assert storage.write_atomic(ref, b"payload") == ref
    assert storage.exists(ref) is True
    assert storage.read_bytes(ref, max_bytes=7) == b"payload"


def test_storage_rejects_directory_and_reports_missing(tmp_path: Path) -> None:
    storage = LocalFileBackupStorage(tmp_path / "store")
    (storage.base_dir / "dir.enc").mkdir()
    assert storage.exists("dir.enc") is False
    with pytest.raises(BackupStorageError):
        storage.read_bytes("dir.enc")
    with pytest.raises(BackupStorageError):
        storage.write_atomic("dir.enc", b"x")
    with pytest.raises(BackupStorageError, match="does not exist"):
        storage.read_bytes("missing.enc")


def _try_symlink(link: Path, target: Path) -> None:
    try:
        os.symlink(target, link)
    except (OSError, NotImplementedError) as exc:  # Windows without Developer Mode / admin
        pytest.skip(f"symlinks not available: {exc}")


def test_storage_does_not_follow_symlink_at_ref(tmp_path: Path) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"SECRET-OUTSIDE")
    storage = LocalFileBackupStorage(tmp_path / "store")
    link = storage.base_dir / "link.enc"
    _try_symlink(link, outside)

    assert storage.exists("link.enc") is False
    with pytest.raises(BackupStorageError):
        storage.read_bytes("link.enc")

    # Writing replaces the link itself; the file it pointed to is untouched.
    storage.write_atomic("link.enc", b"new-backup")
    assert outside.read_bytes() == b"SECRET-OUTSIDE"
    assert not link.is_symlink()
    assert storage.read_bytes("link.enc") == b"new-backup"


def test_storage_detects_file_swapped_between_check_and_open(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    storage = LocalFileBackupStorage(tmp_path / "store")
    storage.write_atomic("real.enc", b"real")
    decoy = tmp_path / "decoy.bin"
    decoy.write_bytes(b"decoy")

    real_open = os.open

    def swapping_open(path, flags, *args, **kwargs):
        # Simulate an attacker replacing the entry after lstat() but before open().
        if Path(path).name == "real.enc":
            return real_open(decoy, flags, *args, **kwargs)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(local_storage_module.os, "open", swapping_open)
    with pytest.raises(BackupStorageError, match="changed while being opened"):
        storage.read_bytes("real.enc")


def test_storage_rejects_hardlink_to_outside_file(tmp_path: Path) -> None:
    outside = tmp_path / "outside-secret.txt"
    outside.write_bytes(b"SECRET OUTSIDE BASE")
    storage = LocalFileBackupStorage(tmp_path / "store")
    try:
        os.link(outside, storage.base_dir / "hl.enc")
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"hard links not available: {exc}")

    assert storage.exists("hl.enc") is False
    with pytest.raises(BackupStorageError, match="multiple hard links"):
        storage.read_bytes("hl.enc")
    # Overwriting replaces the directory entry only; the outside file is untouched.
    storage.write_atomic("hl.enc", b"fresh")
    assert outside.read_bytes() == b"SECRET OUTSIDE BASE"
    assert storage.read_bytes("hl.enc") == b"fresh"


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFOs only")
def test_storage_does_not_block_when_file_swapped_for_fifo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    storage = LocalFileBackupStorage(tmp_path / "store")
    storage.write_atomic("real.enc", b"real")
    real_open = os.open

    def swap_to_fifo_then_open(path, flags, *args, **kwargs):
        if Path(path).name == "real.enc":
            os.unlink(path)
            os.mkfifo(path)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(local_storage_module.os, "open", swap_to_fifo_then_open)
    # Without O_NONBLOCK this open() would block forever waiting for a writer.
    with pytest.raises(BackupStorageError):
        storage.read_bytes("real.enc")


def test_storage_recreates_deleted_base_dir_on_write(tmp_path: Path) -> None:
    storage = LocalFileBackupStorage(tmp_path / "store")
    storage.base_dir.rmdir()
    assert storage.write_atomic("a.enc", b"x") == "a.enc"
    assert storage.read_bytes("a.enc") == b"x"


def test_storage_non_regular_rejected_by_precheck(tmp_path: Path) -> None:
    storage = LocalFileBackupStorage(tmp_path / "store")
    (storage.base_dir / "dir.enc").mkdir()
    with pytest.raises(BackupStorageError, match="not a regular file"):
        storage.read_bytes("dir.enc")
    link = storage.base_dir / "link.enc"
    _try_symlink(link, tmp_path)
    with pytest.raises(BackupStorageError, match="not a regular file"):
        storage.read_bytes("link.enc")


# ---------------------------------------------------------------------------
# 5. Additional contract checks raised by the second review
# ---------------------------------------------------------------------------

_HOSTILE_ENVELOPES = [
    b'{"format_version": ' + b"9" * 5000 + b"}",
    b"[" * 200_000,
    b'{"a": ' + b'{"b": ' * 50_000 + b"1" + b"}" * 50_001,
    b"\xff\xfe\x00",
    b"\x00",
    b"null",
    b"1e999999",
    b'"' + b"\\ud800" + b'"',
]


@pytest.mark.parametrize("raw", _HOSTILE_ENVELOPES)
def test_hostile_envelope_only_raises_recovery_errors(raw: bytes) -> None:
    with pytest.raises(RecoveryError) as exc_info:
        BackupEnvelope.from_bytes(raw)
    assert isinstance(exc_info.value, BackupFormatError)


@pytest.mark.parametrize(
    "key_id",
    [pytest.param("\ud800", id="lone-surrogate"), pytest.param("k1\x00", id="nul"),
     pytest.param("k\n1", id="newline"), pytest.param("k" * 257, id="too-long")],
)
def test_envelope_rejects_unsafe_key_id(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
    key_id: str,
) -> None:
    _, _, obj = _valid_envelope_obj(tmp_path, alice_account, bob_id)
    raw = json.dumps({**obj, "key_id": key_id}).encode("ascii")  # ASCII-escaped JSON
    with pytest.raises(BackupFormatError):
        BackupEnvelope.from_bytes(raw)


def test_deeply_nested_extensions_raise_validation_error(
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    deep = json.loads('{"x":' + "[" * 600 + "]" * 600 + "}")
    with pytest.raises(ValidationError):
        make_message(sender_id=alice_account.account_id, recipient_id=bob_id, extensions=deep)


@pytest.mark.parametrize("field", ["ciphertext", "nonce", "extensions"])
def test_lone_surrogate_rejected_at_message_validation(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
    field: str,
) -> None:
    good = make_message(sender_id=alice_account.account_id, recipient_id=bob_id)
    row = _message_out(good)
    if field == "extensions":
        row["new_field"] = "\ud800"
    else:
        row[field] = "x\ud800"
    with pytest.raises(ValidationError):
        MessageRecord.from_message_out(row)

    # Sync fails cleanly at validation time (not as a DB transaction error).
    source = RecentMessagesOnlySource(bob_id, lambda owner, peer: [row])
    with SQLiteMessageRepository(tmp_path / f"sur-{field}.db") as repo:
        with pytest.raises(ValidationError):
            SyncManager(repo, source).sync(alice_account)


def test_sync_rejects_non_page_object(
    tmp_path: Path,
    alice_account: AccountContext,
) -> None:
    source = FakeRemoteMessageSource({None: {"messages": [], "has_more": False}})  # type: ignore[dict-item]
    with SQLiteMessageRepository(tmp_path / "nonpage.db") as repo:
        with pytest.raises(SyncError):
            SyncManager(repo, source).sync(alice_account)
        assert repo.get_sync_checkpoint(alice_account.account_id, source.source_name) is None


def test_sync_reports_self_contradicting_page_even_if_only_extensions_differ(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    old = make_message(sender_id=alice_account.account_id, recipient_id=bob_id)
    with SQLiteMessageRepository(tmp_path / "selfcontra.db") as repo:
        repo.save_messages(alice_account.account_id, [old])
        a1 = make_message(
            sender_id=old.sender_id, recipient_id=old.recipient_id, message_id=old.id,
            created_at=old.created_at, extensions={"device_id": "a"},
        )
        a2 = make_message(
            sender_id=old.sender_id, recipient_id=old.recipient_id, message_id=old.id,
            created_at=old.created_at, extensions={"device_id": "b"},
        )
        source = FakeRemoteMessageSource(
            {None: RemoteMessagePage(messages=(a1, a2), next_cursor="c1", has_more=False)}
        )
        with pytest.raises(MessageConflictError) as exc_info:
            SyncManager(repo, source).sync(alice_account)
        assert exc_info.value.conflicts[0].source == "duplicate_in_batch"
        assert repo.get_sync_checkpoint(alice_account.account_id, source.source_name) is None


def test_extension_drift_reconcile_scales_linearly(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    import time

    n_pages, per_page = 60, 100
    msgs = [
        make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=i)
        for i in range(n_pages * per_page)
    ]
    with SQLiteMessageRepository(tmp_path / "scale.db") as repo:
        repo.save_messages(alice_account.account_id, msgs)
        pages = {}
        for p in range(n_pages):
            chunk = tuple(
                make_message(
                    sender_id=m.sender_id, recipient_id=m.recipient_id, message_id=m.id,
                    created_at=m.created_at, extensions={"device_id": "x"},
                )
                for m in msgs[p * per_page : (p + 1) * per_page]
            )
            cursor = None if p == 0 else f"c{p}"
            pages[cursor] = RemoteMessagePage(
                messages=chunk, next_cursor=f"c{p + 1}", has_more=p < n_pages - 1
            )
        start = time.perf_counter()
        result = SyncManager(repo, FakeRemoteMessageSource(pages)).sync(alice_account)
        elapsed = time.perf_counter() - start
        assert len(result.extensions_divergent) == n_pages * per_page
        assert result.inserted == 0
        # Generous bound to catch a quadratic regression without being timing-flaky.
        assert elapsed < 10
