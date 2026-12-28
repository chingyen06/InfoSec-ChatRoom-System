"""Persist pending ciphertext -> journal attempt -> crypto -> state -> delivery.

Replay commits inside Member 3's live decrypt. After that, retry_state writes a
bounded in-memory completion without invoking crypto again. retry_pending may
invoke crypto ONLY if the durable journal proves no attempt began. Interrupted
attempts without their receipt require explicit recovery/history-key support
(C03); they are never reset into a new live decrypt. No plaintext goes to disk.

Compose with a device-bound HandshakeService. Its one receive owner invokes this
handler outside its ordering lock, after Outbox Echo routing. The caller owns
closing this service at logout/reinitialization and clearing delivered plaintext.
"""

import asyncio
from dataclasses import dataclass

from client.application.archives import ArchiveTicket
from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError, ContextStamp
from client.application.events import FrameReceived
from client.application.messaging_events import PlaintextReceived
from client.application.receive_events import ReceiveOutcome
from client.application.storage_work import StorageWork
from client.domain.context import normalize_uuid
from client.domain.messages import MessageEnvelope
from client.domain.receiving import ReceiveCompletion, ReceiveStatus
from client.integrations.messaging import MessagingBridgeError
from client.integrations.receive_frames import inspect_incoming
from client.storage.messages import MessageConflictError
from client.storage.migrations import LocalDatabaseError


@dataclass(frozen=True, slots=True, repr=False)
class _Completion:
    envelope: MessageEnvelope
    completion: ReceiveCompletion
    event: PlaintextReceived | None = None
    archive: ArchiveTicket | None = None


class ReceiveService:
    def __init__(self, context: ContextStamp, repository, messenger, *, is_current, event_sink,
                 max_buffered=64, max_buffer_bytes=2 * 1024 * 1024, archive=None):
        self._archive = archive
        if (type(context) is not ContextStamp or context.device_id is None or repository.scope != context.scope
                or not callable(is_current) or type(max_buffered) is not int or not 1 <= max_buffered <= 1024
                or type(max_buffer_bytes) is not int or not 1 <= max_buffer_bytes <= 16 * 1024 * 1024):
            raise ApplicationContractError("Receiving requires a bound scope and bounded memory limits")
        self._context, self._repository, self._messenger = context, repository, messenger
        self._guard, self._sink = is_current, event_sink
        self._limit, self._bytes_limit = max_buffered, max_buffer_bytes
        self._completions, self._inputs = {}, {}
        self._denied_peers, self._input_peers = set(), {}
        self._lock = asyncio.Lock()
        self._closed = False
        self._storage_work = StorageWork()
        if callable(getattr(messenger, "set_incoming_handler", None)):
            messenger.set_incoming_handler(self.route_frame)

    @property
    def context(self):
        return self._context

    def _clear(self):
        self._completions.clear()
        self._inputs.clear()
        self._input_peers.clear()

    @staticmethod
    def _peer(envelope):
        data = envelope.to_message_out()
        return data["sender_id"], data["sender_device_id"]

    def _blocked(self, envelope):
        return self._peer(envelope) in self._denied_peers

    def prevent_peer(self, user, device):
        """Fence delivery immediately, including a decrypt currently in flight."""
        peer = normalize_uuid(user), normalize_uuid(device)
        self._denied_peers.add(peer)
        for message_id, item in tuple(self._completions.items()):
            if self._peer(item.envelope) == peer:
                self._completions.pop(message_id, None)
        for message_id, target in tuple(self._input_peers.items()):
            if target == peer:
                self._inputs.pop(message_id, None)
                self._input_peers.pop(message_id, None)

    def _check(self):
        if self._closed or not self._guard(self.context):
            self._clear()
            raise StaleOperationError()

    async def _storage(self, operation):
        self._check()
        result = await self._storage_work.run(operation)
        self._check()
        return result

    def _notify(self, status, message_id=None):
        self._check()
        event = ReceiveOutcome(self.context, status, message_id)
        if status in (ReceiveStatus.NOT_INCOMING, ReceiveStatus.IGNORED):
            return event
        try:
            self._sink.publish(event)
        except Exception:
            raise ApplicationContractError("Incoming outcome could not be delivered; durable state is retained") from None
        return event

    @staticmethod
    def _size(raw):
        return len(raw.encode("utf-8")) if type(raw) is str else len(raw)

    def _room(self, message_id, cost):
        completions = [item for key, item in self._completions.items() if key != message_id]
        inputs = [frame for key, frame in self._inputs.items() if key != message_id]
        used = sum(self._size(item.envelope.raw_json) + (self._size(item.event.raw_frame) + len(item.event.plaintext) if item.event else 0)
                   + (len(item.archive.sealed) if item.archive is not None else 0)
                   for item in completions) + sum(self._size(frame.raw_frame) for frame in inputs)
        return len(completions) + len(inputs) < self._limit and used + cost <= self._bytes_limit

    def _known_status(self, record):
        if (record.verification_state, record.decryption_state) == ("verified", "decrypted"):
            return ReceiveStatus.DUPLICATE
        if record.verification_state == "missing_key":
            return ReceiveStatus.MISSING_KEYS
        if record.verification_state == "rejected":
            return ReceiveStatus.REPLAY_REJECTED if record.last_error_code == "receive_replay_rejected" else ReceiveStatus.REJECTED
        if record.last_error_code is not None or (record.verification_state, record.decryption_state) != ("pending", "pending"):
            return ReceiveStatus.RECOVERY_REQUIRED
        return None

    @staticmethod
    def _matches(event, frame, envelope):
        if type(event) is not PlaintextReceived or event.context != frame.context or event.raw_frame != frame.raw_frame:
            return False
        data, header = envelope.to_message_out(), event.header
        return ((header.session_id, header.sender_id, header.sender_device_id, header.recipient_id, header.recipient_device_id,
                 header.sequence, header.message_type, header.version, event.unsigned_server_id, event.unsigned_created_at)
                == (data["session_id"], data["sender_id"], data["sender_device_id"], data["recipient_id"], data["recipient_device_id"],
                    data["sequence"], data["type"], data["version"], data["id"], data["created_at"]))

    async def receive(self, frame: FrameReceived):
        self._check()
        if type(frame) is not FrameReceived or frame.context != self.context:
            raise StaleOperationError()
        candidate = await self._storage(lambda: inspect_incoming(self.context, frame.raw_frame))
        if candidate.envelope is None:
            return self._notify(candidate.status)
        envelope, message_id = candidate.envelope, candidate.envelope.id
        async with self._lock:
            self._check()
            if self._blocked(envelope):
                return self._notify(ReceiveStatus.IGNORED, message_id)
            previous_input = self._inputs.get(message_id)
            if previous_input is not None:
                previous = await self._storage(lambda: inspect_incoming(self.context, previous_input.raw_frame))
                if previous.envelope is None or previous.envelope.differing_fields(envelope):
                    return self._notify(ReceiveStatus.CONFLICT, message_id)
            try:
                record = await self._storage(lambda: self._repository.stage(self.context.device_id, envelope))
            except MessageConflictError:
                return self._notify(ReceiveStatus.CONFLICT, message_id)
            except LocalDatabaseError:
                if self._blocked(envelope):
                    return self._notify(ReceiveStatus.IGNORED, message_id)
                if message_id in self._completions:
                    return self._notify(ReceiveStatus.STATE_SAVE_FAILED, message_id)
                if self._room(message_id, self._size(frame.raw_frame)):
                    self._inputs[message_id] = frame
                    self._input_peers[message_id] = self._peer(envelope)
                    return self._notify(ReceiveStatus.PENDING_SAVE_FAILED, message_id)
                return self._notify(ReceiveStatus.BUFFER_FULL, message_id)
            self._inputs.pop(message_id, None)
            self._input_peers.pop(message_id, None)
            if self._blocked(envelope):
                return self._notify(ReceiveStatus.IGNORED, message_id)
            if message_id in self._completions:
                return await self._finish(message_id)
            status = self._known_status(record)
            if status is not None:
                return self._notify(status, message_id)
            cost = self._size(frame.raw_frame) + self._size(envelope.raw_json) + candidate.plaintext_bound
            if not self._room(message_id, cost):
                return self._notify(ReceiveStatus.BUFFER_FULL, message_id)
            try:
                claimed = await self._storage(lambda: self._repository.claim(self.context.device_id, envelope))
            except LocalDatabaseError:
                return self._notify(ReceiveStatus.PENDING_SAVE_FAILED, message_id)
            if not claimed:
                return self._notify(ReceiveStatus.RECOVERY_REQUIRED, message_id)
            if self._blocked(envelope):
                return self._notify(ReceiveStatus.IGNORED, message_id)
            try:
                event = await self._messenger.verify_incoming(frame)
                self._check()
                if self._blocked(envelope):
                    return self._notify(ReceiveStatus.IGNORED, message_id)
                if not self._matches(event, frame, envelope) or len(event.plaintext) > candidate.plaintext_bound:
                    completion = _Completion(envelope, ReceiveCompletion.UNCERTAIN)
                else:
                    ticket = self._archive.received(self.context, envelope, event) if self._archive else None
                    if isinstance(ticket, ArchiveTicket) and not self._room(message_id, cost + len(ticket.sealed)):
                        self._archive.failed = True
                        ticket = None
                    completion = _Completion(envelope, ReceiveCompletion.VERIFIED, event, ticket)
            except StaleOperationError:
                raise
            except asyncio.CancelledError:
                try:
                    await self._storage(lambda: self._repository.complete(self.context.device_id, envelope, ReceiveCompletion.UNCERTAIN))
                except (LocalDatabaseError, StaleOperationError):
                    pass
                raise
            except MessagingBridgeError as error:
                result = ({"missing_keys": ReceiveCompletion.MISSING_KEYS, "authentication_failed": ReceiveCompletion.REJECTED,
                           "replay_rejected": ReceiveCompletion.REPLAY_REJECTED, "invalid": ReceiveCompletion.REJECTED}.get(error.reason)
                          if error.kind == "protocol" else None)
                completion = _Completion(envelope, result or ReceiveCompletion.UNCERTAIN)
            except Exception:
                self._check()
                completion = _Completion(envelope, ReceiveCompletion.UNCERTAIN)
            if self._blocked(envelope):
                return self._notify(ReceiveStatus.IGNORED, message_id)
            self._completions[message_id] = completion
            return await self._finish(message_id)

    async def _finish(self, message_id):
        proof = self._completions[message_id]
        if self._blocked(proof.envelope):
            self._completions.pop(message_id, None)
            return self._notify(ReceiveStatus.IGNORED, message_id)
        try:
            await self._storage(lambda: self._repository.complete(self.context.device_id, proof.envelope, proof.completion))
        except MessageConflictError:
            self._completions.pop(message_id, None)
            return self._notify(ReceiveStatus.CONFLICT, message_id)
        except LocalDatabaseError:
            if self._blocked(proof.envelope):
                return self._notify(ReceiveStatus.IGNORED, message_id)
            return self._notify(ReceiveStatus.STATE_SAVE_FAILED, message_id)
        # Remove BEFORE delivery. publish() may enqueue then raise; attempting it
        # again could duplicate plaintext. A durable verification is not a read.
        self._completions.pop(message_id, None)
        self._check()
        if self._blocked(proof.envelope):
            return self._notify(ReceiveStatus.IGNORED, message_id)
        if proof.event is not None:
            if proof.archive is not None:
                await self._archive.commit(proof.archive, proof.envelope)
                self._check()
                if self._blocked(proof.envelope):
                    return self._notify(ReceiveStatus.IGNORED, message_id)
            try:
                self._sink.publish(proof.event)
            except Exception:
                return self._notify(ReceiveStatus.DELIVERY_UNCERTAIN, message_id)
            return self._notify(ReceiveStatus.DELIVERED, message_id)
        status = {ReceiveCompletion.MISSING_KEYS: ReceiveStatus.MISSING_KEYS, ReceiveCompletion.REJECTED: ReceiveStatus.REJECTED,
                  ReceiveCompletion.REPLAY_REJECTED: ReceiveStatus.REPLAY_REJECTED, ReceiveCompletion.UNCERTAIN: ReceiveStatus.RECOVERY_REQUIRED}
        return self._notify(status[proof.completion], message_id)

    async def retry_state(self, message_id):
        """Only retry a retained completion transaction/delivery, never crypto."""
        message_id = normalize_uuid(message_id)
        async with self._lock:
            self._check()
            if message_id not in self._completions:
                return self._notify(ReceiveStatus.RECOVERY_REQUIRED, message_id)
            return await self._finish(message_id)

    async def retry_pending(self, message_id):
        """Resume ciphertext that never started crypto; journal forbids replay."""
        message_id = normalize_uuid(message_id)
        self._check()
        frame = self._inputs.get(message_id)
        if frame is None:
            record = await self._storage(lambda: self._repository.get(self.context.device_id, message_id))
            if record is None:
                return self._notify(ReceiveStatus.RECOVERY_REQUIRED, message_id)
            raw = '{"v":1,"type":"message","data":' + record.envelope.raw_json + '}'
            frame = FrameReceived(self.context, raw)
        return await self.receive(frame)

    async def route_frame(self, frame):
        result = await self.receive(frame)
        return result.status != ReceiveStatus.NOT_INCOMING

    async def recover_interrupted(self):
        """After prior owner stopped; preserve pending, never claim verification."""
        async with self._lock:
            return await self._storage(lambda: self._repository.recover_interrupted(self.context.device_id))

    def retire(self):
        """Synchronously forbid delivery and drop retained plaintext on logout."""
        self._closed = True
        if callable(getattr(self._messenger, "clear_incoming_handler", None)):
            self._messenger.clear_incoming_handler(self.route_frame)
        self._clear()

    async def close(self):
        self.retire()
        await self._storage_work.close()

    async def discard_sessions(self, session_ids):
        """Drop retained plaintext/ciphertext after session retirement."""
        retired = frozenset(session_ids)
        async with self._lock:
            self._check()
            for message_id, item in tuple(self._completions.items()):
                if item.envelope.session_id in retired:
                    self._completions.pop(message_id, None)
            for message_id, frame in tuple(self._inputs.items()):
                candidate = await self._storage(lambda: inspect_incoming(self.context, frame.raw_frame))
                if candidate.envelope is not None and candidate.envelope.session_id in retired:
                    self._inputs.pop(message_id, None)
                    self._input_peers.pop(message_id, None)

    async def invalidate_peer(self, peer_user_id, peer_device_id):
        """Discard only that peer's buffered results after an explicit untrust."""
        self.prevent_peer(peer_user_id, peer_device_id)
        async with self._lock:
            self._check()
            for message_id, item in tuple(self._completions.items()):
                data = item.envelope.to_message_out()
                if (data["sender_id"], data["sender_device_id"]) == (peer_user_id, peer_device_id):
                    self._completions.pop(message_id, None)
            for message_id, frame in tuple(self._inputs.items()):
                candidate = await self._storage(lambda: inspect_incoming(self.context, frame.raw_frame))
                if candidate.envelope is not None:
                    data = candidate.envelope.to_message_out()
                    if (data["sender_id"], data["sender_device_id"]) == (peer_user_id, peer_device_id):
                        self._inputs.pop(message_id, None)
                        self._input_peers.pop(message_id, None)
