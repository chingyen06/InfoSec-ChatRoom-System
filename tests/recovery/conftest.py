"""Shared test fixtures and test-only doubles for P4 recovery tests."""

from __future__ import annotations

import uuid
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from client.recovery.models import (
    AccountContext,
    AuthorizationDecision,
    MessageRecord,
    RecoveryRequest,
    RemoteMessagePage,
)


@pytest.fixture
def alice_id() -> uuid.UUID:
    return uuid.UUID("11111111-1111-4111-8111-111111111111")


@pytest.fixture
def bob_id() -> uuid.UUID:
    return uuid.UUID("22222222-2222-4222-8222-222222222222")


@pytest.fixture
def charlie_id() -> uuid.UUID:
    return uuid.UUID("33333333-3333-4333-8333-333333333333")


@pytest.fixture
def alice_account(alice_id: uuid.UUID) -> AccountContext:
    return AccountContext(account_id=alice_id, device_id="alice-device-1")


@pytest.fixture
def bob_account(bob_id: uuid.UUID) -> AccountContext:
    return AccountContext(account_id=bob_id, device_id="bob-device-1")


def make_message(
    *,
    sender_id: uuid.UUID,
    recipient_id: uuid.UUID,
    ciphertext: str = "opaque-ciphertext",
    nonce: str | None = None,
    created_at: datetime | None = None,
    message_id: uuid.UUID | None = None,
    extensions: dict[str, Any] | None = None,
    offset_seconds: int = 0,
) -> MessageRecord:
    base = datetime(2026, 11, 1, 8, 0, 0, tzinfo=timezone.utc)
    ts = created_at if created_at is not None else base + timedelta(seconds=offset_seconds)
    return MessageRecord(
        id=message_id if message_id is not None else uuid.uuid4(),
        sender_id=sender_id,
        recipient_id=recipient_id,
        ciphertext=ciphertext,
        nonce=nonce,
        created_at=ts,
        extensions=extensions or {},
    )


class FakeRemoteMessageSource:
    """Test-only paginated RemoteMessageSource with optional fault injection."""

    is_complete_history: bool = True

    def __init__(
        self,
        pages: Mapping[str | None, RemoteMessagePage],
        *,
        source_name: str = "fake-paginated-source",
        fail_on_cursor: str | None = None,
        fail_times: int = 0,
    ) -> None:
        self.source_name = source_name
        self._pages = dict(pages)
        self._fail_on_cursor = fail_on_cursor
        self._fail_times = fail_times
        self.calls: list[str | None] = []

    def fetch_page(
        self,
        owner_id: uuid.UUID,
        cursor: str | None = None,
        *,
        limit: int = 100,
    ) -> RemoteMessagePage:
        self.calls.append(cursor)
        if self._fail_on_cursor == cursor and self._fail_times > 0:
            self._fail_times -= 1
            raise ConnectionError(f"Simulated network failure at cursor={cursor!r}")
        if cursor not in self._pages:
            raise KeyError(f"Unexpected cursor {cursor!r}")
        return self._pages[cursor]


class FakeRecoveryAuthorizer:
    """Test-only RecoveryAuthorizer for verifying state transitions (NEVER production default)."""

    def __init__(
        self,
        *,
        authorize: bool = True,
        authorization_ref: str | None = "test-p3-auth-ref-001",
        reason: str = "Approved by test-only fake authorizer",
    ) -> None:
        self._authorize = authorize
        self._authorization_ref = authorization_ref
        self._reason = reason
        self.seen_requests: list[RecoveryRequest] = []

    def invalidate_request(self, request):
        self._authorize = False

    def restore_authorized(self, request, account, recovery_manager, *, dry_run):
        assert self._authorize and request.authorization_ref == self._authorization_ref
        return recovery_manager.restore_backup(account, request.backup_ref, dry_run=dry_run)

    def authorize_cross_device_recovery(
        self,
        request: RecoveryRequest,
        *,
        proof: Mapping[str, Any] | None = None,
    ) -> AuthorizationDecision:
        self.seen_requests.append(request)
        return AuthorizationDecision(
            authorized=self._authorize,
            reason=self._reason,
            authorization_ref=self._authorization_ref if self._authorize else None,
            authorized_by_device_id="alice-trusted-device-0",
        )
