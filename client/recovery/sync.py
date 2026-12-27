"""Incremental message synchronization core and P1 recent-only adapter."""

from __future__ import annotations

import uuid
from collections.abc import Callable, Mapping, Sequence
from typing import Any

from client.recovery.errors import AccountScopeError, SyncError, ValidationError
from client.recovery.interfaces import MessageRepository, RemoteMessageSource
from client.recovery.models import (
    AccountContext,
    MessageRecord,
    RemoteMessagePage,
    SyncCheckpoint,
    SyncResult,
    canonical_json_str,
    normalize_uuid,
    utcnow,
)


_PROTECTED_EXTENSIONS = frozenset({
    "version", "type", "session_id", "sequence", "signature", "sender_device_id", "recipient_device_id",
})
_P2_ENVELOPE = "infosec-chatroom/p2-envelope"


def _metadata_only_drift(local: MessageRecord, remote: MessageRecord) -> bool:
    # The P2 adapter must validate the complete scoped envelope and its namespace.
    if _P2_ENVELOPE in local.extensions or _P2_ENVELOPE in remote.extensions:
        return False

    def protected(record: MessageRecord) -> str:
        # Preserve missing vs null and JSON type differences such as 1 vs true.
        return canonical_json_str({
            key: record.extensions[key] for key in _PROTECTED_EXTENSIONS if key in record.extensions
        })

    return protected(local) == protected(remote)


class SyncManager:
    """Synchronizes remote message pages atomically with persisted checkpoints."""

    def __init__(
        self,
        repository: MessageRepository,
        remote_source: RemoteMessageSource,
        *,
        page_size: int = 100,
        max_pages: int = 1000,
    ) -> None:
        if type(page_size) is not int or page_size <= 0:
            raise ValidationError("page_size must be a positive integer")
        if type(max_pages) is not int or max_pages <= 0:
            raise ValidationError("max_pages must be a positive integer")
        self._repository = repository
        self._remote_source = remote_source
        self._page_size = page_size
        self._max_pages = max_pages

    def sync(
        self,
        account: AccountContext,
        *,
        max_pages: int | None = None,
    ) -> SyncResult:
        """Fetch pages from remote_source and commit each page with its checkpoint atomically."""
        budget = self._max_pages if max_pages is None else max_pages
        if type(budget) is not int or budget <= 0:
            raise ValidationError("max_pages must be a positive integer")

        checkpoint = self._repository.get_sync_checkpoint(
            account.account_id,
            self._remote_source.source_name,
        )
        current_cursor = checkpoint.cursor if checkpoint is not None else None

        pages_fetched = 0
        total_inserted = 0
        total_skipped = 0
        is_complete_history = self._remote_source.is_complete_history and (
            checkpoint.is_complete_history if checkpoint is not None else True
        )
        completed = False
        # dict as an insertion-ordered set: O(1) membership even for very large syncs.
        extensions_divergent: dict[uuid.UUID, None] = {}

        for _ in range(budget):
            page = self._remote_source.fetch_page(
                account.account_id,
                cursor=current_cursor,
                limit=self._page_size,
            )
            if not isinstance(page, RemoteMessagePage):
                raise SyncError("RemoteMessageSource returned a non-RemoteMessagePage object")
            pages_fetched += 1
            is_complete_history = is_complete_history and page.is_complete_history

            # RemoteMessagePage materializes messages into a tuple, so the same items are
            # validated here and imported below (a generator cannot be silently exhausted).
            page_messages = page.messages
            for msg in page_messages:
                if not isinstance(msg, MessageRecord):
                    raise SyncError("Remote source returned non-MessageRecord item")
                if not msg.belongs_to(account.account_id):
                    raise AccountScopeError(
                        f"Remote message {msg.id} does not belong to account {account.account_id}"
                    )

            if page.has_more and (page.next_cursor is None or page.next_cursor == current_cursor):
                raise SyncError("RemoteMessageSource returned non-advancing cursor with has_more=True")

            page_messages, divergent = self._reconcile_extension_drift(
                account.account_id, page_messages
            )
            extensions_divergent.update(dict.fromkeys(divergent))

            next_checkpoint = SyncCheckpoint(
                owner_id=account.account_id,
                source_name=self._remote_source.source_name,
                cursor=page.next_cursor,
                updated_at=utcnow(),
                is_complete_history=is_complete_history,
            )
            batch_result = self._repository.import_messages_atomic(
                account.account_id,
                page_messages,
                dry_run=False,
                checkpoint=next_checkpoint,
            )

            total_inserted += batch_result.inserted
            total_skipped += batch_result.skipped
            current_cursor = page.next_cursor

            if not page.has_more:
                completed = True
                break

        return SyncResult(
            owner_id=account.account_id,
            source_name=self._remote_source.source_name,
            pages_fetched=pages_fetched,
            inserted=total_inserted,
            skipped=total_skipped,
            conflicts=(),
            final_cursor=current_cursor,
            completed=completed,
            is_complete_history=is_complete_history,
            extensions_divergent=tuple(extensions_divergent),
        )

    def _reconcile_extension_drift(
        self,
        owner_id: uuid.UUID,
        messages: tuple[MessageRecord, ...],
    ) -> tuple[tuple[MessageRecord, ...], tuple[uuid.UUID, ...]]:
        """Keep the local copy when a remote message differs from it only in `extensions`.

        `extensions` exists to carry fields the backend adds later (e.g. a new `device_id`
        column on MessageOut). Without this step, a legitimate backend schema addition would
        make every already-synced message a MessageConflictError; because the recent-100
        endpoint keeps returning those messages, sync for that peer would fail forever.

        Differences in any core field (sender/recipient/ciphertext/nonce/created_at) are NOT
        reconciled here and still surface as MessageConflictError from the repository. Nor
        are IDs the page itself contradicts (two remote copies that differ in any way): those
        are left untouched so the repository reports a duplicate_in_batch conflict.
        """
        if not messages:
            return messages, ()

        first_remote: dict[uuid.UUID, MessageRecord] = {}
        self_inconsistent: set[uuid.UUID] = set()
        for msg in messages:
            previous = first_remote.setdefault(msg.id, msg)
            if previous is not msg and not previous.content_equals(msg):
                self_inconsistent.add(msg.id)

        existing = self._repository.get_messages_by_ids(owner_id, list(first_remote))
        if not existing:
            return messages, ()

        reconciled: list[MessageRecord] = []
        divergent: dict[uuid.UUID, None] = {}
        for msg in messages:
            local = existing.get(msg.id)
            if (
                local is not None
                and msg.id not in self_inconsistent
                and local.differing_fields(msg) == ("extensions",)
                and _metadata_only_drift(local, msg)
            ):
                reconciled.append(local)
                divergent[msg.id] = None
            else:
                reconciled.append(msg)
        return tuple(reconciled), tuple(divergent)


class RecentMessagesOnlySource:
    """Adapter for P1's current GET /messages?peer_id=<uuid> endpoint (recent 100 only).

    IMPORTANT: P1's Phase 1 backend does NOT support pagination, cursor, or since
    parameters. This adapter retrieves recent messages for a single peer only and
    explicitly reports is_complete_history=False; it MUST NOT be treated as full
    history synchronization.
    """

    is_complete_history: bool = False

    def __init__(
        self,
        peer_id: uuid.UUID,
        fetcher: Callable[[uuid.UUID, uuid.UUID], Sequence[Mapping[str, Any]]],
        *,
        source_name: str | None = None,
    ) -> None:
        self._peer_id = normalize_uuid(peer_id, "peer_id")
        self._fetcher = fetcher
        self.source_name = source_name or f"recent_messages:{self._peer_id}"

    def fetch_page(
        self,
        owner_id: uuid.UUID,
        cursor: str | None = None,
        *,
        limit: int = 100,
    ) -> RemoteMessagePage:
        """Fetch recent messages for (owner_id, peer_id) without assuming cursor support."""
        owner_uuid = normalize_uuid(owner_id, "owner_id")
        raw_items = self._fetcher(owner_uuid, self._peer_id)
        messages = tuple(MessageRecord.from_message_out(item) for item in raw_items)
        return RemoteMessagePage(
            messages=messages,
            next_cursor=None,
            has_more=False,
            is_complete_history=False,
        )
