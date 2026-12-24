"""M4 tests: SyncManager pagination/checkpoints and RecoveryRequestManager state machine."""

from __future__ import annotations

import sqlite3
import uuid
from dataclasses import replace
from pathlib import Path

import pytest

from client.recovery.adapters.aesgcm_cipher import InMemoryDemoKeyProvider
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.adapters.sqlite_repository import SQLiteMessageRepository
from client.recovery.backup import BackupManager
from client.recovery.errors import (
    AccountScopeError,
    AuthorizationRequiredError,
    InvalidStateTransitionError,
    MessageConflictError,
    RepositoryTransactionError,
    SyncError,
)
from client.recovery.models import (
    AccountContext,
    RecoveryMode,
    RecoveryRequestStatus,
    RemoteMessagePage,
)
from client.recovery.recovery import RecoveryManager, RecoveryRequestManager
from client.recovery.sync import RecentMessagesOnlySource, SyncManager
from tests.recovery.conftest import (
    FakeRecoveryAuthorizer,
    FakeRemoteMessageSource,
    make_message,
)


def test_sync_multipage_overlapping_pages_interrupt_and_resume(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    m1 = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=1)
    m2 = make_message(sender_id=bob_id, recipient_id=alice_account.account_id, offset_seconds=2)
    m3 = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=3)

    pages = {
        None: RemoteMessagePage(messages=(m1, m2), next_cursor="c1", has_more=True),
        "c1": RemoteMessagePage(messages=(m2, m3), next_cursor="c2", has_more=False),
    }
    source = FakeRemoteMessageSource(pages, fail_on_cursor="c1", fail_times=1)

    with SQLiteMessageRepository(tmp_path / "sync.db") as repo:
        sync_mgr = SyncManager(repo, source, page_size=2)

        # First attempt fails on page 2 after committing page 1 and checkpoint "c1".
        with pytest.raises(ConnectionError):
            sync_mgr.sync(alice_account)

        cp = repo.get_sync_checkpoint(alice_account.account_id, source.source_name)
        assert cp is not None
        assert cp.cursor == "c1"
        assert [m.id for m in repo.snapshot_messages(alice_account.account_id)] == [m1.id, m2.id]

        # Resume from checkpoint "c1": fetches page 2, skips overlapping m2, inserts m3.
        res = sync_mgr.sync(alice_account)
        assert res.completed is True
        assert res.pages_fetched == 1
        assert res.inserted == 1
        assert res.skipped == 1
        assert res.final_cursor == "c2"
        assert res.is_complete_history is True
        assert source.calls == [None, "c1", "c1"]
        assert [m.id for m in repo.snapshot_messages(alice_account.account_id)] == [m1.id, m2.id, m3.id]


@pytest.mark.parametrize(
    ("local", "remote"),
    [
        ({"version": 2}, {}),
        ({}, {"version": 2}),
        ({"signature": None}, {}),
        ({"sequence": 1}, {"sequence": True}),
        ({"version": 2}, {"version": 2.0}),
        ({"signature": "old", "label": "a"}, {"signature": "new", "label": "b"}),
    ],
)
def test_protected_extension_conflict_keeps_previous_page_and_cursor(
    alice_account: AccountContext, bob_id: uuid.UUID, local: dict, remote: dict,
) -> None:
    owner = alice_account.account_id
    original = make_message(sender_id=owner, recipient_id=bob_id, extensions=local)
    incoming = replace(original, extensions=remote)
    other = make_message(sender_id=owner, recipient_id=bob_id, offset_seconds=1)
    source = FakeRemoteMessageSource({
        None: RemoteMessagePage((original,), "c1", True),
        "c1": RemoteMessagePage((other, incoming), "c2", False),
    })
    with SQLiteMessageRepository() as repo:
        with pytest.raises(MessageConflictError) as error:
            SyncManager(repo, source).sync(alice_account)
        assert error.value.conflicts[0].message_id == original.id
        assert repo.snapshot_messages(owner) == [original]
        assert repo.get_sync_checkpoint(owner, source.source_name).cursor == "c1"


def test_v2_optional_metadata_drift_preserves_local_copy(alice_account: AccountContext, bob_id: uuid.UUID) -> None:
    owner = alice_account.account_id
    original = make_message(sender_id=owner, recipient_id=bob_id, extensions={"version": 2, "sequence": 1})
    incoming = replace(original, extensions={**original.extensions, "label": "new"})
    source = FakeRemoteMessageSource({None: RemoteMessagePage((incoming,), "c1", False)})
    with SQLiteMessageRepository() as repo:
        repo.save_messages(owner, [original])
        result = SyncManager(repo, source).sync(alice_account)
        assert result.extensions_divergent == (original.id,)
        assert result.final_cursor == "c1"
        assert repo.snapshot_messages(owner) == [original]


def test_sync_does_not_advance_checkpoint_on_db_error_or_conflict(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
    charlie_id: uuid.UUID,
) -> None:
    m1 = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=1)
    m2 = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=2)
    m2_conflict = make_message(
        sender_id=alice_account.account_id,
        recipient_id=bob_id,
        message_id=m2.id,
        ciphertext="conflicting-remote",
        created_at=m2.created_at,
    )

    pages = {
        None: RemoteMessagePage(messages=(m1,), next_cursor="c1", has_more=True),
        "c1": RemoteMessagePage(messages=(m2_conflict,), next_cursor="c2", has_more=False),
    }
    source = FakeRemoteMessageSource(pages)

    with SQLiteMessageRepository(tmp_path / "sync_err.db") as repo:
        repo.save_messages(alice_account.account_id, [m2])
        sync_mgr = SyncManager(repo, source)

        with pytest.raises(MessageConflictError):
            sync_mgr.sync(alice_account)

        # Page 1 committed c1, page 2 rolled back so checkpoint stayed at c1 (not c2).
        cp = repo.get_sync_checkpoint(alice_account.account_id, source.source_name)
        assert cp is not None
        assert cp.cursor == "c1"

        # Simulate DB error during page 2 retry -> checkpoint still remains at c1.
        pages["c1"] = RemoteMessagePage(messages=(m1,), next_cursor="c2", has_more=False)
        original_import = repo.import_messages_atomic

        def failing_import(*args, **kwargs):
            raise RepositoryTransactionError("simulated DB failure")

        monkeypatch.setattr(repo, "import_messages_atomic", failing_import)
        with pytest.raises(RepositoryTransactionError):
            sync_mgr.sync(alice_account)
        monkeypatch.setattr(repo, "import_messages_atomic", original_import)

        assert repo.get_sync_checkpoint(alice_account.account_id, source.source_name).cursor == "c1"

        # Out-of-scope remote message rejected before touching DB.
        bad_source = FakeRemoteMessageSource(
            {
                None: RemoteMessagePage(
                    messages=(make_message(sender_id=bob_id, recipient_id=charlie_id),),
                    next_cursor="bad",
                    has_more=False,
                )
            },
            source_name="bad-scope",
        )
        with pytest.raises(AccountScopeError):
            SyncManager(repo, bad_source).sync(alice_account)
        assert repo.get_sync_checkpoint(alice_account.account_id, "bad-scope") is None

        # Non-advancing cursor with has_more=True must fail cleanly.
        loop_source = FakeRemoteMessageSource(
            {
                None: RemoteMessagePage(messages=(m1,), next_cursor=None, has_more=True),
            },
            source_name="loop-source",
        )
        with pytest.raises(SyncError):
            SyncManager(repo, loop_source).sync(alice_account)


def test_recent_messages_only_source_adapter_marks_incomplete_history(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    msg_id = uuid.uuid4()

    def fake_p1_messages_fetcher(owner_id: uuid.UUID, peer_id: uuid.UUID):
        assert owner_id == alice_account.account_id
        assert peer_id == bob_id
        return [
            {
                "id": str(msg_id),
                "sender_id": str(bob_id),
                "recipient_id": str(alice_account.account_id),
                "ciphertext": "recent-msg",
                "nonce": None,
                "created_at": "2026-11-01T08:00:00Z",
            }
        ]

    source = RecentMessagesOnlySource(bob_id, fake_p1_messages_fetcher)
    assert source.is_complete_history is False

    with SQLiteMessageRepository(tmp_path / "recent.db") as repo:
        res = SyncManager(repo, source).sync(alice_account)
        assert res.is_complete_history is False
        assert res.inserted == 1
        assert res.final_cursor is None
        assert len(repo.snapshot_messages(alice_account.account_id)) == 1


def test_recovery_request_manager_same_and_cross_device_lifecycle(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage = LocalFileBackupStorage(tmp_path / "backups")
    key_provider = InMemoryDemoKeyProvider()
    key_provider.create_ephemeral_key(alice_account.account_id, key_id="k1")

    with SQLiteMessageRepository(tmp_path / "src.db") as src_repo:
        src_repo.save_messages(
            alice_account.account_id,
            [make_message(sender_id=alice_account.account_id, recipient_id=bob_id)],
        )
        BackupManager(src_repo, storage, key_provider=key_provider).create_backup(
            alice_account, "b.enc"
        )

    with SQLiteMessageRepository(tmp_path / "dst.db") as dst_repo:
        recovery_mgr = RecoveryManager(dst_repo, storage, key_provider=key_provider)

        # Default manager denies cross-device authorization and keeps request in PENDING_AUTH.
        req_mgr = RecoveryRequestManager()
        cross_req = req_mgr.create_cross_device_request(
            alice_account,
            target_device_id="alice-new-phone",
            backup_ref="b.enc",
        )
        assert cross_req.mode == RecoveryMode.CROSS_DEVICE
        assert cross_req.status == RecoveryRequestStatus.PENDING_AUTH

        with pytest.raises(AuthorizationRequiredError):
            req_mgr.authorize_request(cross_req.request_id)
        assert req_mgr.get_request(cross_req.request_id).status == RecoveryRequestStatus.PENDING_AUTH

        with pytest.raises(AuthorizationRequiredError):
            req_mgr.execute_cross_device_restore(
                cross_req.request_id,
                account=alice_account,
                recovery_manager=recovery_mgr,
            )

        # Same-device mode succeeds directly when key is locally present.
        same_req, same_res = req_mgr.execute_same_device_restore(
            alice_account, recovery_mgr, "b.enc"
        )
        assert same_req.mode == RecoveryMode.SAME_DEVICE
        assert same_req.status == RecoveryRequestStatus.COMPLETED
        assert same_res.inserted == 1

    # Test-only FakeRecoveryAuthorizer allows testing full cross-device state transitions.
    with SQLiteMessageRepository(tmp_path / "dst_cross.db") as dst_cross:
        recovery_mgr = RecoveryManager(dst_cross, storage, key_provider=key_provider)
        fake_auth = FakeRecoveryAuthorizer(authorize=True)
        auth_mgr = RecoveryRequestManager(authorizer=fake_auth)

        req = auth_mgr.create_cross_device_request(
            alice_account,
            target_device_id="alice-tablet",
            backup_ref="b.enc",
        )
        req_auth = auth_mgr.authorize_request(req.request_id, proof={"challenge": "ok"})
        assert req_auth.status == RecoveryRequestStatus.AUTHORIZED
        assert req_auth.authorization_ref == "test-p3-auth-ref-001"

        tablet_account = AccountContext(account_id=alice_account.account_id, device_id="alice-tablet")
        req_done = auth_mgr.execute_cross_device_restore(
            req.request_id,
            account=tablet_account,
            recovery_manager=recovery_mgr,
        )
        assert req_done.status == RecoveryRequestStatus.COMPLETED
        assert req_done.result is not None and req_done.result.inserted == 1

        # Terminal state cannot transition again.
        with pytest.raises(InvalidStateTransitionError):
            auth_mgr.cancel_request(req.request_id)
        with pytest.raises(InvalidStateTransitionError):
            auth_mgr.authorize_request(req.request_id)

        # Cancelling PENDING_AUTH works and prevents subsequent restore/auth.
        req2 = auth_mgr.create_cross_device_request(
            alice_account,
            target_device_id="alice-laptop",
            backup_ref="b.enc",
        )
        cancelled = auth_mgr.cancel_request(req2.request_id, reason="user cancelled")
        assert cancelled.status == RecoveryRequestStatus.CANCELLED
        with pytest.raises(InvalidStateTransitionError):
            auth_mgr.authorize_request(req2.request_id)


def test_cross_device_restore_binds_target_device_and_preserves_request_on_dry_run(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    storage = LocalFileBackupStorage(tmp_path / "backups")
    key_provider = InMemoryDemoKeyProvider()
    key_provider.create_ephemeral_key(alice_account.account_id, key_id="k1")

    with SQLiteMessageRepository(tmp_path / "src.db") as src_repo:
        src_repo.save_messages(
            alice_account.account_id,
            [make_message(sender_id=alice_account.account_id, recipient_id=bob_id)],
        )
        BackupManager(src_repo, storage, key_provider=key_provider).create_backup(
            alice_account, "b.enc"
        )

    with SQLiteMessageRepository(tmp_path / "dst.db") as dst_repo:
        recovery_mgr = RecoveryManager(dst_repo, storage, key_provider=key_provider)
        auth_mgr = RecoveryRequestManager(authorizer=FakeRecoveryAuthorizer(authorize=True))

        req = auth_mgr.create_cross_device_request(
            alice_account,
            target_device_id="alice-new-tablet",
            backup_ref="b.enc",
        )
        auth_mgr.authorize_request(req.request_id)

        # Wrong device_id or device_id=None must be rejected and leave request AUTHORIZED.
        with pytest.raises(AuthorizationRequiredError):
            auth_mgr.execute_cross_device_restore(
                req.request_id,
                account=alice_account,  # device_id="alice-device-1"
                recovery_manager=recovery_mgr,
            )
        with pytest.raises(AuthorizationRequiredError):
            auth_mgr.execute_cross_device_restore(
                req.request_id,
                account=AccountContext(account_id=alice_account.account_id, device_id=None),
                recovery_manager=recovery_mgr,
            )
        assert auth_mgr.get_request(req.request_id).status == RecoveryRequestStatus.AUTHORIZED

        # dry_run=True on bound target device returns preview without consuming AUTHORIZED state.
        target_account = AccountContext(
            account_id=alice_account.account_id,
            device_id="alice-new-tablet",
        )
        dry_req = auth_mgr.execute_cross_device_restore(
            req.request_id,
            account=target_account,
            recovery_manager=recovery_mgr,
            dry_run=True,
        )
        assert dry_req.result is not None and dry_req.result.dry_run is True
        assert dry_req.result.inserted == 1
        assert dst_repo.snapshot_messages(alice_account.account_id) == []
        assert auth_mgr.get_request(req.request_id).status == RecoveryRequestStatus.AUTHORIZED

        # Subsequent real restore consumes the same AUTHORIZED request.
        done_req = auth_mgr.execute_cross_device_restore(
            req.request_id,
            account=target_account,
            recovery_manager=recovery_mgr,
            dry_run=False,
        )
        assert done_req.status == RecoveryRequestStatus.COMPLETED
        assert len(dst_repo.snapshot_messages(alice_account.account_id)) == 1


def test_delayed_authorization_cannot_resurrect_cancelled_request(
    alice_account: AccountContext,
) -> None:
    from client.recovery.models import AuthorizationDecision

    class CancellingDuringAuthAuthorizer:
        def __init__(self, mgr: RecoveryRequestManager) -> None:
            self._mgr = mgr

        def authorize_cross_device_recovery(self, request, *, proof=None):
            # Simulate concurrent cancellation before authorization response arrives.
            self._mgr.cancel_request(request.request_id, reason="cancelled mid-flight")
            return AuthorizationDecision(
                authorized=True,
                reason="late approval",
                authorization_ref="late-ref",
            )

    mgr = RecoveryRequestManager()
    mgr._authorizer = CancellingDuringAuthAuthorizer(mgr)
    req = mgr.create_cross_device_request(
        alice_account,
        target_device_id="alice-new-phone",
        backup_ref="b.enc",
    )

    with pytest.raises(InvalidStateTransitionError):
        mgr.authorize_request(req.request_id)

    assert mgr.get_request(req.request_id).status == RecoveryRequestStatus.CANCELLED


def test_sync_preserves_incomplete_history_flag_across_checkpoint_resume(
    tmp_path: Path,
    alice_account: AccountContext,
    bob_id: uuid.UUID,
) -> None:
    m1 = make_message(sender_id=alice_account.account_id, recipient_id=bob_id, offset_seconds=1)
    m2 = make_message(sender_id=bob_id, recipient_id=alice_account.account_id, offset_seconds=2)

    pages = {
        None: RemoteMessagePage(
            messages=(m1,),
            next_cursor="c1",
            has_more=True,
            is_complete_history=False,
        ),
        "c1": RemoteMessagePage(
            messages=(m2,),
            next_cursor="c2",
            has_more=False,
            is_complete_history=True,
        ),
    }
    source = FakeRemoteMessageSource(pages, fail_on_cursor="c1", fail_times=1)

    with SQLiteMessageRepository(tmp_path / "sync_incomplete.db") as repo:
        sync_mgr = SyncManager(repo, source)

        with pytest.raises(ConnectionError):
            sync_mgr.sync(alice_account)

        cp = repo.get_sync_checkpoint(alice_account.account_id, source.source_name)
        assert cp is not None
        assert cp.cursor == "c1"
        assert cp.is_complete_history is False

        resumed = sync_mgr.sync(alice_account)
        assert resumed.completed is True
        assert resumed.is_complete_history is False
        cp_final = repo.get_sync_checkpoint(alice_account.account_id, source.source_name)
        assert cp_final is not None
        assert cp_final.is_complete_history is False
