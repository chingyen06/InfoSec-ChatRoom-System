"""Encrypt once, persist exact ciphertext, then attempt one ordered write.

No plaintext/private key/session key is stored. A failed enqueue retains ONLY
the prepared ciphertext in memory until retry/close. Allocated crypto sequences
are never rolled back. Caller-generated local_id identifies one immutable intent;
call retry(local_id), rather than submitting plaintext again.

One service owns one connection/device. On restart, call recover_interrupted()
only after stopping the prior owner, and establish fresh trusted handshakes.
Resends preserve the old encrypted frame/session/sequence. No automatic resend,
server-error settlement happens here. Unsigned references can only produce a
bounded, connection-local hint for an attempted frame. If the messenger supports
pre-crypto routing, local Sender Echoes are matched before adapter processing.
"""

import asyncio
import math
from collections import OrderedDict
from dataclasses import dataclass
from enum import StrEnum

from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError, ContextStamp
from client.application.echo_events import EchoOutcome
from client.application.events import FrameReceived
from client.application.handshakes import HandshakeError
from client.application.messaging_events import MessageReference, RemoteNotice
from client.application.outbox_events import OutboxNotice
from client.application.storage_work import StorageWork
from client.application.revocation_policy import RevocationBlocked
from client.integrations.messaging import MessagingBridgeError
from client.integrations.outbox_frames import inspect_prepared
from client.storage.migrations import LocalDatabaseError
from client.storage.outbox import OutboxConflictError, OutboxRepository, OutboxState
from client.domain.context import normalize_uuid
from client.domain.message_metadata import normalize_session_id
from client.domain.echo import EchoReceipt, EchoStatus


class SendStatus(StrEnum):
    AWAITING_CONFIRMATION = "awaiting_confirmation"
    RESULT_UNKNOWN = "result_unknown"
    LOCAL_SAVE_FAILED = "local_save_failed"
    STATE_SAVE_FAILED = "state_save_failed"
    PREPARATION_FAILED = "preparation_failed"
    STORAGE_UNAVAILABLE = "storage_unavailable"
    NOT_READY = "not_ready"
    QUEUE_BLOCKED = "queue_blocked"
    TERMINAL = "terminal"
    RESOURCE_LIMIT = "resource_limit"


@dataclass(frozen=True, slots=True, repr=False)
class SendResult:
    context: ContextStamp
    local_id: str
    status: SendStatus
    state: OutboxState | None = None
    attempt_count: int = 0


class OutboxService:
    def __init__(self, context: ContextStamp, repository: OutboxRepository, messenger, *, is_current,
                 confirmation_timeout=15, max_unsaved=64, event_sink=None, delivery_guard=None, archive=None):
        self._archive = archive
        self._pending_archive = {}
        self._pending_peers, self._timer_peers, self._denied_peers = {}, {}, set()
        if (type(context) is not ContextStamp or context.device_id is None or context.scope != repository.scope
                or not callable(is_current) or type(confirmation_timeout) not in (int, float)
                or not math.isfinite(confirmation_timeout) or not 0 < confirmation_timeout <= 300
                or type(max_unsaved) is not int or not 1 <= max_unsaved <= 1024):
            raise ApplicationContractError("Outbox requires a bound account/device and bounded limits")
        self._context, self._repository, self._messenger = context, repository, messenger
        self._guard, self._timeout, self._limit = is_current, confirmation_timeout, max_unsaved
        self._unsaved, self._timers = {}, {}
        self._notice_items = OrderedDict()
        self._retired_timers = []
        self._lock = asyncio.Lock()
        self._closed = False
        self._storage_work = StorageWork()
        self._echo_sink = event_sink
        self._delivery_guard = delivery_guard
        if callable(getattr(messenger, "set_message_router", None)):
            messenger.set_message_router(self.route_frame)

    @property
    def context(self):
        return self._context

    def _check(self):
        if not self._guard(self.context):
            self._unsaved.clear()
            self._pending_archive.clear()
            self._pending_peers.clear()
            self._notice_items.clear()
            raise StaleOperationError()
        if self._closed:
            raise ApplicationContractError("Outbox connection owner has been closed")

    def _check_peer(self, user, device, *, replay=False):
        self._check()
        if ((user, device) in self._denied_peers or self._delivery_guard is not None
                and not self._delivery_guard(self.context, user, device, replay=replay)):
            raise RevocationBlocked()

    def match_notice(self, notice):
        """Consume at most one hint for an exact frame attempted by this owner.

        No database, timer, delivery or trust state changes. The input has no
        attempt ID: a hint describes the packet, never the outcome of a retry.
        Called synchronously by the owning runtime's event sink, outside DB work.
        """
        self._check()
        if (type(notice) is not RemoteNotice or notice.context != self.context or notice.kind != "error"
                or type(notice.ref) is not MessageReference or type(notice.code) is not str
                or not 1 <= len(notice.code) <= 64):
            return None
        ref = notice.ref
        try:
            device, session = normalize_uuid(ref.recipient_device_id), normalize_session_id(ref.session_id)
            if session is None or type(ref.sequence) is not int or not 1 <= ref.sequence <= 2**64 - 1:
                return None
        except ValueError:
            return None
        matches = [row for row in self._notice_items.values()
                   if (row.recipient_device_id, row.session_id, row.sequence) == (device, session, ref.sequence)]
        if len(matches) != 1:
            return None
        row = matches[0]
        try:
            self._check_delivery(row, replay=False)
        except RevocationBlocked:
            return None
        self._notice_items.pop(row.local_id, None)
        return OutboxNotice(self.context, row.local_id, row.peer_id, row.recipient_device_id,
                            row.session_id, row.sequence, row.attempt_count, notice.code)

    def prevent_peer(self, user, device):
        """Drop only this peer's transient work; durable ciphertext is retained."""
        peer = normalize_uuid(user), normalize_uuid(device)
        self._denied_peers.add(peer)
        for local_id, frame in tuple(self._unsaved.items()):
            if (frame.peer_user_id, frame.peer_device_id) == peer:
                self._unsaved.pop(local_id, None)
        for local_id, target in tuple(self._pending_peers.items()):
            if target == peer:
                self._pending_peers.pop(local_id, None)
                self._pending_archive.pop(local_id, None)
        for local_id, target in tuple(self._timer_peers.items()):
            if target == peer:
                self._cancel_timer(local_id)

    async def invalidate_peer(self, user, device):
        self.prevent_peer(user, device)
        # Wait for already-started crypto/storage without cancelling its owner.
        async with self._lock:
            self._check()
            self.prevent_peer(user, device)

    @staticmethod
    def _id(value):
        try:
            return normalize_uuid(value)
        except ValueError:
            raise ApplicationContractError("Outbox local identifier must be a UUID") from None

    async def _storage(self, operation):
        self._check()
        result = await self._storage_work.run(operation)
        self._check()
        return result

    def _result(self, local_id, status, row=None):
        self._check()
        if row and row.state in (OutboxState.STORED, OutboxState.FAILED, OutboxState.CANCELLED):
            status = SendStatus.TERMINAL
        return SendResult(self.context, local_id, status, row.state if row else None, row.attempt_count if row else 0)

    async def _get(self, local_id):
        return await self._storage(lambda: self._repository.get(local_id, self.context.device_id))

    async def _save(self, local_id):
        frame = self._unsaved[local_id]
        self._check_peer(frame.peer_user_id, frame.peer_device_id)
        try:
            row = await self._storage(lambda: self._repository.enqueue(local_id, frame))
        except OutboxConflictError:
            raise
        except LocalDatabaseError:
            return None
        self._unsaved.pop(local_id, None)
        return row

    async def send(self, *, local_id, session_id, peer_user_id, peer_device_id, plaintext):
        """Submit one intent. Duplicate local IDs are rejected before encryption."""
        local_id = self._id(local_id)
        async with self._lock:
            self._check()
            self._check_peer(peer_user_id, peer_device_id)
            try:
                previous = await self._get(local_id)
            except LocalDatabaseError:
                return self._result(local_id, SendStatus.STORAGE_UNAVAILABLE)
            if local_id in self._unsaved or previous is not None:
                raise OutboxConflictError()
            if len(self._unsaved) >= self._limit:
                return self._result(local_id, SendStatus.QUEUE_BLOCKED)
            try:
                prepared = await self._messenger.prepare_message(
                    session_id=session_id, peer_user_id=peer_user_id, peer_device_id=peer_device_id, plaintext=plaintext,
                )
                self._check()
                self._check_peer(peer_user_id, peer_device_id)
                inspect_prepared(prepared)
                if (prepared.context, prepared.session_id, prepared.peer_user_id, prepared.peer_device_id) != (
                        self.context, session_id, peer_user_id, peer_device_id):
                    raise ApplicationContractError("Prepared ciphertext belongs to a different send intent")
            except (StaleOperationError, RevocationBlocked):
                raise
            except HandshakeError:
                return self._result(local_id, SendStatus.NOT_READY)
            except MessagingBridgeError as error:
                return self._result(local_id, SendStatus.RESOURCE_LIMIT if error.reason == "resource_limit"
                                    else SendStatus.PREPARATION_FAILED)
            except ApplicationContractError:
                return self._result(local_id, SendStatus.PREPARATION_FAILED)
            ticket = self._archive.prepared(local_id, prepared, plaintext) if self._archive else None
            del plaintext
            if ticket is not None:
                if len(self._pending_archive) >= 64:
                    oldest = next(iter(self._pending_archive))
                    self._pending_archive.pop(oldest)
                    self._pending_peers.pop(oldest, None)
                    self._archive.failed = True
                self._pending_archive[local_id] = ticket
                self._pending_peers[local_id] = (peer_user_id, peer_device_id)
            self._unsaved[local_id] = prepared
            row = await self._save(local_id)
            if row is None:
                return self._result(local_id, SendStatus.LOCAL_SAVE_FAILED)
            return await self._attempt(row, replay=False)

    async def retry(self, local_id):
        """Retry saving/writing the original ciphertext, never call encryption."""
        local_id = self._id(local_id)
        async with self._lock:
            self._check()
            if local_id in self._unsaved:
                row = await self._save(local_id)
                if row is None:
                    return self._result(local_id, SendStatus.LOCAL_SAVE_FAILED)
            else:
                row = await self._get(local_id)
            if row is None:
                raise ApplicationContractError("Outbox item is unavailable for this account/device")
            return await self._attempt(row, replay=True)

    def _cancel_timer(self, local_id):
        self._notice_items.pop(local_id, None)
        self._timer_peers.pop(local_id, None)
        task = self._timers.pop(local_id, None)
        if task is not None and task is not asyncio.current_task():
            task.cancel()

    @staticmethod
    def _consume(task):
        if not task.cancelled():
            task.exception()

    async def _confirmation_expired(self, row):
        try:
            await asyncio.sleep(self._timeout)
            async with self._lock:
                await self._unknown(row, reason="confirmation_timeout")
        except (LocalDatabaseError, StaleOperationError, ApplicationContractError):
            # A durable SENDING row is still visibly unconfirmed and will become
            # UNKNOWN through explicit recovery. Never invent acknowledgement.
            pass
        finally:
            if self._timers.get(row.local_id) is asyncio.current_task():
                self._timers.pop(row.local_id, None)
                self._timer_peers.pop(row.local_id, None)
                self._notice_items.pop(row.local_id, None)

    async def _unknown(self, row, *, reason="send_unknown"):
        return await self._storage(lambda: self._repository.mark_unknown(
            row.local_id, self.context.device_id, row.attempt_count, reason=reason,
        ))

    async def _attempt(self, row, *, replay):
        self._check_delivery(row, replay)
        if row.state == OutboxState.SENDING:
            return self._result(row.local_id, SendStatus.AWAITING_CONFIRMATION, row)
        if row.state not in (OutboxState.PENDING, OutboxState.UNKNOWN):
            return self._result(row.local_id, SendStatus.TERMINAL, row)
        try:
            claimed = await self._storage(lambda: self._repository.claim(row.local_id, self.context.device_id, replay=replay))
        except LocalDatabaseError:
            return self._result(row.local_id, SendStatus.STATE_SAVE_FAILED, row)
        if claimed is None:
            return self._result(row.local_id, SendStatus.QUEUE_BLOCKED, row)
        row = claimed
        self._check_delivery(row, replay)
        self._cancel_timer(row.local_id)
        timer = asyncio.create_task(self._confirmation_expired(row))
        timer.add_done_callback(self._consume)
        self._timers[row.local_id] = timer
        self._timer_peers[row.local_id] = (row.peer_id, row.recipient_device_id)
        while len(self._notice_items) >= 64:
            self._notice_items.popitem(last=False)  # Only hints expire, never valid sessions or replay records.
        self._notice_items[row.local_id] = row
        try:
            frame = row.prepared_for(self.context)
            if replay:
                await self._messenger.replay_prepared(frame)
            else:
                await self._messenger.send_prepared(frame)
            self._check()
        except StaleOperationError:
            raise
        except asyncio.CancelledError:
            try:
                await self._unknown(row)
            except (LocalDatabaseError, StaleOperationError, ApplicationContractError):
                pass
            raise
        except Exception:
            try:
                updated = await self._unknown(row)
            except LocalDatabaseError:
                return self._result(row.local_id, SendStatus.STATE_SAVE_FAILED, row)
            return self._result(row.local_id, SendStatus.RESULT_UNKNOWN, updated or row)
        return self._result(row.local_id, SendStatus.AWAITING_CONFIRMATION, row)

    def _check_delivery(self, row, replay):
        self._check_peer(row.peer_id, row.recipient_device_id, replay=replay)

    async def inspect(self, local_id):
        self._check()
        return await self._get(self._id(local_id))

    async def list_items(self):
        return await self._storage(lambda: self._repository.list_items(self.context.device_id))

    async def accept_echo(self, frame: FrameReceived):
        """Confirm independently of live crypto. Only a matching local ticket can seal a history copy."""
        async with self._lock:
            self._check()
            if type(frame) is not FrameReceived or frame.context != self.context:
                raise StaleOperationError()
            try:
                receipt = await self._storage(lambda: self._repository.confirm_echo(self.context.device_id, frame.raw_frame))
            except LocalDatabaseError:
                receipt = EchoReceipt(EchoStatus.STORAGE_FAILED)
            self._check()
            if receipt.status in (EchoStatus.CONFIRMED, EchoStatus.DUPLICATE):
                self._cancel_timer(receipt.local_id)
                ticket = self._pending_archive.pop(receipt.local_id, None)
                self._pending_peers.pop(receipt.local_id, None)
                if ticket is not None and receipt.status == EchoStatus.CONFIRMED:
                    await self._archive.commit(ticket, local_id=receipt.local_id, echo=frame.raw_frame)
                    self._check()
            outcome = EchoOutcome(self.context, receipt.status, receipt.local_id,
                                  receipt.server_message_id, receipt.unsigned_created_at)
            if self._echo_sink is not None and receipt.status not in (EchoStatus.INCOMING, EchoStatus.IGNORED, EchoStatus.NOT_MESSAGE):
                try:
                    self._echo_sink.publish(outcome)
                except Exception:
                    raise ApplicationContractError("Echo outcome could not be delivered; durable state is retained") from None
            return outcome

    async def route_frame(self, frame: FrameReceived) -> bool:
        outcome = await self.accept_echo(frame)
        return outcome.status not in (EchoStatus.INCOMING, EchoStatus.NOT_MESSAGE)

    async def recover_interrupted(self):
        """Call after the previous connection stopped. Does not send any frame."""
        async with self._lock:
            self._check()
            for local_id in tuple(self._timers):
                self._cancel_timer(local_id)
            return await self._storage(lambda: self._repository.recover_interrupted(self.context.device_id))

    def retire(self):
        """Invalidate the owner and cancel timers before asynchronous draining."""
        self._closed = True
        self._notice_items.clear()
        if callable(getattr(self._messenger, "clear_message_router", None)):
            self._messenger.clear_message_router(self.route_frame)
        self._unsaved.clear()
        self._pending_archive.clear()
        self._pending_peers.clear()
        self._timer_peers.clear()
        timers = tuple(self._timers.values())
        self._timers.clear()
        for timer in timers:
            timer.cancel()
        self._retired_timers.extend(timers)

    async def close(self):
        self.retire()
        timers = tuple(self._retired_timers)
        await asyncio.gather(*timers, return_exceptions=True)
        self._retired_timers.clear()
        await self._storage_work.close()
