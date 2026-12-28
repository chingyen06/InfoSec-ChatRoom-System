"""Member 2 bridge to Member 3's public MessagingAdapter methods only.

Use on one application event loop. A private single-worker executor keeps adapter
operations off that loop and ordered even when a caller is cancelled. Cancellation
retires this adapter; its public close runs after any in-flight operation. Create
a fresh bridge/adapter for a new login, server or device binding.

This bridge never sends, retries, logs, persists, resolves trust, or generates keys.
The caller sends HandshakeProgress.outgoing_frame before application traffic and
closes the affected session on delivery failure. Outbox/receive storage ordering
belongs to the subsequent application coordination tasks.
"""

from __future__ import annotations

import asyncio
import json
from concurrent.futures import ThreadPoolExecutor
from typing import Protocol

from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError, ContextStamp
from client.application.events import FailureCode, FrameReceived, OperationFailed
from client.application.messaging_events import (
    EncryptedFramePrepared,
    HandshakeProgress,
    MessageHeader,
    PlaintextReceived,
    MessageReference,
    RemoteNotice,
    SenderEchoReceived,
    SessionSnapshot,
)
from client.domain.context import normalize_uuid
from client.protocol.errors import (ProtocolError, ReplayRejectedError, MessageAuthenticationError,
                                    SessionNotFoundError, SessionKeyError, SessionExpiredError, SessionStateError,
                                    SessionLimitError)
from client.protocol.frame_dispatcher import TransportNotice
from client.protocol.handshake_orchestrator import HandshakeAction
from client.protocol.messaging_adapter import AuthenticatedMessage, SenderEcho


class AdapterPort(Protocol):
    def start_handshake(self, *, peer_user_id: str, peer_device_id: str): ...
    def receive_frame(self, raw_frame: str | bytes): ...
    def encrypt_for_peer(self, *, peer_user_id: str, peer_device_id: str, plaintext: bytes, session_id: str | None = None): ...
    def get_session_info(self, session_id: str): ...
    def abort_handshake(self, session_id: str) -> bool: ...
    def close_session(self, session_id: str) -> None: ...
    def invalidate_peer(self, peer_device_id: str) -> int: ...
    def close_peer(self, peer_device_id: str) -> int: ...
    def cleanup_inactive(self) -> int: ...
    def close(self) -> int: ...


class MessagingBridgeError(Exception):
    def __init__(self, kind, *, reason=None):
        self.kind = kind
        self.reason = reason if reason in ("missing_keys", "authentication_failed", "replay_rejected", "invalid", "resource_limit") else None
        super().__init__({"closed": "Messaging bridge is closed", "protocol": "Messaging operation was rejected",
                          "adapter": "Messaging adapter response was invalid", "events": "Messaging event could not be delivered"}[kind])


def _identifier(value):
    try:
        return normalize_uuid(value)
    except ValueError:
        raise ApplicationContractError("Messaging identifier must be a UUID") from None


def _encode(frame):
    if type(frame) is not dict:
        raise MessagingBridgeError("adapter")
    try:
        return json.dumps(frame, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    except (TypeError, ValueError, RecursionError):
        raise MessagingBridgeError("adapter") from None


class MessagingBridge:
    """Inject a fresh adapter constructed for this exact server/account/device.

    The public SessionInfo validates account/device binding on returned messages;
    server binding remains the adapter factory's responsibility (no private scope
    or manager state is inspected here).
    """

    def __init__(self, context: ContextStamp, adapter: AdapterPort, *, is_current, event_sink):
        if type(context) is not ContextStamp or context.device_id is None or not callable(is_current):
            raise ApplicationContractError("Messaging requires a device-bound origin and login guard")
        self._context, self._adapter = context, adapter
        self._is_current, self._sink = is_current, event_sink
        self._executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix="m2-messaging")
        self._lock = asyncio.Lock()
        self._closed = False
        self._close_future = None

    @property
    def context(self):
        return self._context

    def _retire(self):
        if not self._closed:
            self._closed = True
            self._close_future = self._executor.submit(self._adapter.close)
            self._executor.shutdown(wait=False)

    def _check(self):
        if not self._is_current(self._context):
            self._retire()
            raise StaleOperationError()
        if self._closed:
            raise MessagingBridgeError("closed")

    def _emit(self, event):
        self._check()
        try:
            self._sink.publish(event)
        except Exception:
            # Delivery loss after a replay/sequence commit cannot be retried by
            # running crypto again. Stop this bridge and let its caller recover.
            self._retire()
            raise MessagingBridgeError("events") from None
        return event

    @staticmethod
    def _consume(future):
        if not future.cancelled():
            future.exception()

    async def _call(self, operation):
        self._check()
        async with self._lock:
            self._check()
            future = asyncio.get_running_loop().run_in_executor(self._executor, operation)
            future.add_done_callback(self._consume)
            try:
                await asyncio.wait({future})
                result = future.result()
            except asyncio.CancelledError:
                self._retire()
                raise
            except SessionLimitError:
                self._check()
                raise MessagingBridgeError("protocol", reason="resource_limit") from None
            except ProtocolError as error:
                self._check()
                self._emit(OperationFailed(self._context, FailureCode.PROTOCOL_FAILED))
                reason = ("replay_rejected" if isinstance(error, ReplayRejectedError) else
                          "authentication_failed" if isinstance(error, MessageAuthenticationError) else
                          "missing_keys" if isinstance(error, (SessionNotFoundError, SessionKeyError, SessionExpiredError, SessionStateError))
                          else "invalid")
                raise MessagingBridgeError("protocol", reason=reason) from None
            except Exception:
                self._check()
                self._retire()
                raise MessagingBridgeError("adapter") from None
            self._check()
            return result

    def _snapshot(self, info):
        if info.local_user_id != self._context.scope.account_id or info.local_device_id != self._context.device_id:
            raise MessagingBridgeError("adapter")
        return SessionSnapshot(info.session_id, info.peer_user_id, info.peer_device_id, info.role.value,
                               info.state.value, info.sent_count, info.highest_received_sequence)

    async def start_handshake(self, *, peer_user_id, peer_device_id):
        user, device = _identifier(peer_user_id), _identifier(peer_device_id)

        def operation():
            action = self._adapter.start_handshake(peer_user_id=user, peer_device_id=device)
            if not isinstance(action, HandshakeAction):
                raise MessagingBridgeError("adapter")
            snapshot = self._snapshot(action.session)
            if (snapshot.peer_user_id, snapshot.peer_device_id) != (user, device):
                raise MessagingBridgeError("adapter")
            return HandshakeProgress(self._context, snapshot, _encode(action.outgoing_frame) if action.outgoing_frame is not None else None)

        return self._emit(await self._call(operation))

    async def receive_frame(self, frame: FrameReceived):
        self._check()
        if type(frame) is not FrameReceived or frame.context != self._context:
            raise StaleOperationError()

        def operation():
            result = self._adapter.receive_frame(frame.raw_frame)
            if isinstance(result, HandshakeAction):
                return HandshakeProgress(self._context, self._snapshot(result.session),
                                         _encode(result.outgoing_frame) if result.outgoing_frame is not None else None)
            if isinstance(result, TransportNotice):
                ref = result.ref and MessageReference(
                    result.ref.recipient_device_id, result.ref.session_id, result.ref.sequence)
                return RemoteNotice(self._context, result.kind, result.session_id, result.payload_type, result.code, ref)
            if isinstance(result, SenderEcho):
                message = result.message
                header = message.envelope.header
                info = self._snapshot(self._adapter.get_session_info(header.session_id))
                if (header.sender_id, header.sender_device_id, header.recipient_id, header.recipient_device_id) != (
                    self._context.scope.account_id, self._context.device_id, info.peer_user_id, info.peer_device_id,
                ):
                    raise MessagingBridgeError("adapter")
                return SenderEchoReceived(self._context, header.session_id, frame.raw_frame, message.server_id, message.created_at)
            if isinstance(result, AuthenticatedMessage):
                header = result.header
                info = self._snapshot(self._adapter.get_session_info(header.session_id))
                if (header.sender_id, header.sender_device_id, header.recipient_id, header.recipient_device_id) != (
                    info.peer_user_id, info.peer_device_id, self._context.scope.account_id, self._context.device_id,
                ) or type(result.plaintext) is not bytes:
                    raise MessagingBridgeError("adapter")
                copied = MessageHeader(header.session_id, header.sender_id, header.sender_device_id, header.recipient_id,
                                       header.recipient_device_id, header.sequence, header.type, header.version)
                return PlaintextReceived(self._context, copied, result.plaintext, frame.raw_frame,
                                         result.unsigned_server_id, result.unsigned_created_at)
            raise MessagingBridgeError("adapter")

        return self._emit(await self._call(operation))

    async def encrypt_for_peer(self, *, peer_user_id, peer_device_id, plaintext, session_id=None):
        user, device = _identifier(peer_user_id), _identifier(peer_device_id)
        sid = _identifier(session_id) if session_id is not None else None
        if type(plaintext) is not bytes:
            raise ApplicationContractError("Messaging plaintext must be bytes")

        def operation():
            frame = self._adapter.encrypt_for_peer(peer_user_id=user, peer_device_id=device, plaintext=plaintext, session_id=sid)
            info = self._snapshot(self._adapter.get_session_info(frame["data"]["session_id"]))
            if ((info.peer_user_id, info.peer_device_id) != (user, device)
                    or (sid is not None and info.session_id != sid)
                    or (frame["data"]["recipient_id"], frame["data"]["recipient_device_id"]) != (user, device)):
                raise MessagingBridgeError("adapter")
            return EncryptedFramePrepared(self._context, info.session_id, user, device, _encode(frame))

        return self._emit(await self._call(operation))

    async def get_session_info(self, session_id):
        sid = _identifier(session_id)
        return await self._call(lambda: self._snapshot(self._adapter.get_session_info(sid)))

    async def abort_handshake(self, session_id):
        sid = _identifier(session_id)
        return await self._call(lambda: self._adapter.abort_handshake(sid))

    async def close_session(self, session_id):
        sid = _identifier(session_id)
        return await self._call(lambda: self._adapter.close_session(sid))

    async def close_peer(self, peer_device_id):
        device = _identifier(peer_device_id)
        return await self._call(lambda: self._adapter.close_peer(device))

    async def invalidate_peer(self, peer_device_id):
        device = _identifier(peer_device_id)
        return await self._call(lambda: self._adapter.invalidate_peer(device))

    async def cleanup_inactive(self):
        return await self._call(self._adapter.cleanup_inactive)

    async def close(self):
        """Retire immediately, then wait for the adapter's ordered public close."""
        self._retire()
        future = asyncio.wrap_future(self._close_future)
        future.add_done_callback(self._consume)
        try:
            await asyncio.wait({future})
            return future.result()
        except Exception:
            raise MessagingBridgeError("adapter") from None
