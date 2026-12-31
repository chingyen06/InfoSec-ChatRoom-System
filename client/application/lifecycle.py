"""Own one login/device runtime and retire it before any replacement.

No raw session key persistence/restoration. Fresh transports/adapters perform new
handshakes, while old Outbox ciphertext is unchanged. Events/plaintext stay in a
bounded, generation-owned queue/cache; Auth invalidation retires them synchronously.
Only explicit trusted actions invalidate devices/peers. Remote notices are hints.
"""

import asyncio
import math
import uuid
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from enum import StrEnum

from client.application.auth import AuthState, AuthenticationRequired, StaleOperationError
from client.application.context import ApplicationContractError, ContextStamp
from client.application.diagnostic_events import DiagnosticKind, DiagnosticSummary, MAX_DIAGNOSTIC_COUNT
from client.application.echo_events import EchoOutcome
from client.application.events import ConnectionChanged, ConnectionState, FailureCode, OperationFailed
from client.application.frame_senders import STRANGERS, current_sender
from client.application.handshake_events import HandshakeFailure, HandshakeIssue
from client.application.handshakes import HandshakeService
from client.application.identity import DeviceIdentity
from client.application.messaging_events import HandshakeProgress, PlaintextReceived, RemoteNotice
from client.application.receive_events import ReceiveOutcome
from client.application.outbox import OutboxService
from client.application.receiving import ReceiveService
from client.application.storage_work import StorageWork
from client.domain.context import AccountScope, normalize_uuid
from client.domain.echo import EchoStatus
from client.domain.receiving import ReceiveStatus
from client.storage.devices import DeviceRepository
from client.storage.messages import MessageRepository
from client.storage.outbox import OutboxRepository
from client.storage.receiving import ReceiveRepository
from client.transport.websocket_client import WebSocketTransport


class LifecycleStatus(StrEnum):
    STOPPED = "stopped"
    STARTING = "starting"
    CONNECTED = "connected"
    SIGNED_OUT = "signed_out"
    REAUTH_REQUIRED = "reauth_required"
    NOT_CONFIGURED = "not_configured"
    IDENTITY_UNAVAILABLE = "identity_unavailable"
    REVOKED = "revoked"
    CONNECTION_LOST = "connection_lost"
    CLOSE_FAILED = "close_failed"
    FAILED = "failed"
    DEVICE_AUTHENTICATION_FAILED = "device_authentication_failed"
    DEVICE_AUTHENTICATION_TIMEOUT = "device_authentication_timeout"
    DEVICE_UNAVAILABLE = "device_unavailable"
    OVERLOADED = "overloaded"


def _diagnostic(event):
    """Fixed categories, rejection budget, and whether per-item metadata is absent."""
    if isinstance(event, OperationFailed) and event.code == FailureCode.PROTOCOL_FAILED:
        return DiagnosticKind.PROTOCOL, True, True
    if isinstance(event, HandshakeIssue):
        if event.reason == HandshakeFailure.RESOURCE_LIMIT:
            return DiagnosticKind.RESOURCE_LIMIT, False, True
        if event.reason == HandshakeFailure.PROTOCOL_FAILED:
            return DiagnosticKind.PROTOCOL, True, event.session_id is None
        if event.reason == HandshakeFailure.PEER_UNAVAILABLE:
            return DiagnosticKind.PEER_UNAVAILABLE, False, event.session_id is None
    if isinstance(event, EchoOutcome) and event.status in (
            EchoStatus.INVALID, EchoStatus.MISMATCH, EchoStatus.CONFLICT, EchoStatus.NOT_FOUND,
            EchoStatus.NOT_ATTEMPTED, EchoStatus.NOT_CONFIRMABLE, EchoStatus.STORAGE_FAILED):
        return DiagnosticKind.ECHO, True, event.local_id is None and event.status != EchoStatus.STORAGE_FAILED
    if isinstance(event, ReceiveOutcome) and event.status in (
            ReceiveStatus.INVALID, ReceiveStatus.REJECTED, ReceiveStatus.REPLAY_REJECTED, ReceiveStatus.CONFLICT,
            ReceiveStatus.MISSING_KEYS, ReceiveStatus.RECOVERY_REQUIRED, ReceiveStatus.DELIVERY_UNCERTAIN,
            ReceiveStatus.BUFFER_FULL, ReceiveStatus.PENDING_SAVE_FAILED, ReceiveStatus.STATE_SAVE_FAILED):
        return DiagnosticKind.RECEIVE, True, event.message_id is None and event.status == ReceiveStatus.INVALID
    if isinstance(event, RemoteNotice):
        if event.kind == "error":
            return DiagnosticKind.REMOTE_ERROR, False, True
        if event.kind == "key_exchange_ack":
            return DiagnosticKind.REMOTE_ACK, False, True
    return None


def _local_fault(event):
    """This client's own storage failed; the peer whose frame was open is not to blame."""
    return event.status in (EchoStatus.STORAGE_FAILED, ReceiveStatus.PENDING_SAVE_FAILED, ReceiveStatus.STATE_SAVE_FAILED,
                            ReceiveStatus.BUFFER_FULL, ReceiveStatus.DELIVERY_UNCERTAIN
                            ) if isinstance(event, (EchoOutcome, ReceiveOutcome)) else False


class ContentStatus(StrEnum):
    ARCHIVED_RECEIVED = "archived_received"
    ARCHIVED_SENT = "archived_sent"
    AVAILABLE = "available"
    MISSING_KEYS = "missing_keys"
    NOT_FOUND = "not_found"
    REVOKED = "revoked"
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True, slots=True, repr=False)
class LifecycleView:
    status: LifecycleStatus
    runtime_id: str | None = None


@dataclass(frozen=True, slots=True, repr=False)
class LocalContent:
    status: ContentStatus
    plaintext: bytes | None = None
    expires_at: int | None = None


@dataclass(frozen=True, slots=True, repr=False)
class MessagingBatch:
    """UI must match runtime_id against the current view before applying it."""

    runtime_id: str | None
    context: ContextStamp | None
    events: tuple


@dataclass(eq=False, repr=False)
class _Run:
    owner: object
    context: ContextStamp
    runtime_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    alive: bool = True
    connected: bool = False
    valid_identity: object = None
    handshake: object = None
    outbox: object = None
    receiving: object = None
    maintenance: object = None
    jobs: set = field(default_factory=set)
    events: deque = field(default_factory=deque)
    plaintext: OrderedDict = field(default_factory=OrderedDict)
    denied_peers: set = field(default_factory=set)
    denied_sessions: set = field(default_factory=set)
    diagnostic_seen: set = field(default_factory=set)
    diagnostic_omitted: dict = field(default_factory=dict)
    rejected: int = 0
    sender_rejections: dict = field(default_factory=dict)

    def accepts(self, origin):
        return (self.alive and self.owner._run is self and origin == self.context and self.owner._auth.accepts(origin)
                and (self.valid_identity is None or self.valid_identity()))

    def ignores(self, sender):
        """A sender that used up its own budget is dropped before storage and crypto."""
        return self.sender_rejections.get(sender, 0) >= self.owner._rejection_limit

    def forgive(self, sender):
        """The user confirmed this device again, so it starts with a fresh budget."""
        self.sender_rejections.pop(sender, None)

    def publish(self, event):
        if not self.accepts(event.context):
            if isinstance(event, PlaintextReceived):
                raise StaleOperationError()
            return
        if isinstance(event, RemoteNotice) and event.kind == "error" and event.ref is not None:
            event = self.outbox.match_notice(event) if self.outbox is not None else None
            if event is None:
                return  # Unknown, duplicate, expired or another connection's reference.
        owner = self.owner
        if isinstance(event, OperationFailed):
            authentication_status = {
                FailureCode.DEVICE_AUTHENTICATION_FAILED: LifecycleStatus.DEVICE_AUTHENTICATION_FAILED,
                FailureCode.DEVICE_AUTHENTICATION_TIMEOUT: LifecycleStatus.DEVICE_AUTHENTICATION_TIMEOUT,
            }.get(event.code)
            if authentication_status is not None:
                if self.connected:
                    owner._retire(authentication_status)
                    return
                owner._status = authentication_status
            if event.code == FailureCode.AUTHENTICATION_REQUIRED:
                owner._auth.require_reauthentication(self.context)
                return
            if event.code == FailureCode.IDENTITY_UNAVAILABLE:
                status = (LifecycleStatus.DEVICE_UNAVAILABLE if owner._permission_guard is not None
                          else LifecycleStatus.IDENTITY_UNAVAILABLE)
                owner._retire(status)
                owner._auth.bind_device(self.context, None)
                owner._status = status
                return
        if isinstance(event, ConnectionChanged):
            if event.state == ConnectionState.CONNECTED:
                self.connected = True
            elif event.state == ConnectionState.DISCONNECTED and self.connected:
                owner._retire(LifecycleStatus.CONNECTION_LOST)
                return
        if isinstance(event, HandshakeIssue) and event.reason == HandshakeFailure.CONNECTION_LOST:
            owner._retire(LifecycleStatus.CONNECTION_LOST)
            return
        diagnostic = _diagnostic(event)
        if diagnostic is not None:
            kind, rejected, fold = diagnostic
            sender = current_sender.get()
            if sender != STRANGERS and _local_fault(event):
                sender = None
            if rejected and sender is not None:
                # One peer may lose its own delivery, never everybody's connection.
                self.sender_rejections[sender] = self.sender_rejections.get(sender, 0) + 1
                fold = fold or sender == STRANGERS
            elif rejected:
                self.rejected += 1
                if self.rejected >= owner._rejection_limit:
                    owner._retire(LifecycleStatus.OVERLOADED)
                    raise StaleOperationError()
            if fold:
                if kind in self.diagnostic_seen:
                    self.diagnostic_omitted[kind] = min(
                        MAX_DIAGNOSTIC_COUNT, self.diagnostic_omitted.get(kind, 0) + 1)
                    return
                self.diagnostic_seen.add(kind)
        if len(self.events) >= 256:
            owner._retire(LifecycleStatus.OVERLOADED)
            raise StaleOperationError()
        if isinstance(event, PlaintextReceived):
            peer = (event.header.sender_id, event.header.sender_device_id)
            if peer in self.denied_peers or event.header.session_id in self.denied_sessions:
                raise StaleOperationError()
            identifier = normalize_uuid(event.unsigned_server_id)
            while self.plaintext and (len(self.plaintext) >= 64 or
                                      sum(len(item.plaintext) for item in self.plaintext.values()) + len(event.plaintext) > 2 * 1024 * 1024):
                self.plaintext.popitem(last=False)
            self.plaintext[identifier] = event
        self.events.append(event)


class MessagingLifecycle:
    def __init__(self, auth, database, directory, *, identity_provider=None, security_provider=None,
                 transport_factory=WebSocketTransport, cleanup_interval=30, permission_guard=None, stop_root=None,
                 runtime_guard_factory=None, archive=None, rejection_limit=256):
        self._archive = archive
        if type(cleanup_interval) not in (int, float) or not math.isfinite(cleanup_interval) or not 0 < cleanup_interval <= 300:
            raise ApplicationContractError("Messaging maintenance interval must be positive and bounded")
        if type(rejection_limit) is not int or not 1 <= rejection_limit <= 4096:
            raise ApplicationContractError("Messaging rejection limit must be between one and 4096")
        self._rejection_limit = rejection_limit
        self._auth, self._database, self._directory = auth, database, directory
        self._identity, self._security, self._transport_factory = identity_provider, security_provider, transport_factory
        self._permission_guard = permission_guard
        self._stop_root = stop_root
        self._runtime_guard_factory = runtime_guard_factory
        self._interval = cleanup_interval
        self._run = None
        self._status = LifecycleStatus.STOPPED
        self._closing, self._failed = [], []
        self._transition = asyncio.Lock()
        self._closed = False
        self._metadata = StorageWork()
        self._unsubscribe = auth.subscribe_invalidation(self._auth_invalidated)

    @property
    def view(self):
        if self._failed:
            return LifecycleView(LifecycleStatus.CLOSE_FAILED)
        if self._auth.current_session is None:
            return LifecycleView(LifecycleStatus.REAUTH_REQUIRED if self._auth.state == AuthState.REAUTH_REQUIRED else LifecycleStatus.SIGNED_OUT)
        return LifecycleView(self._status, self._run.runtime_id if self._run is not None else None)

    def _auth_invalidated(self):
        self._retire(LifecycleStatus.STOPPED)

    @staticmethod
    def _consume(task):
        if not task.cancelled():
            task.exception()

    def _retire(self, status):
        self._status = status
        run, self._run = self._run, None
        if run is None:
            return
        run.alive = False
        run.events.clear()
        run.plaintext.clear()
        run.diagnostic_seen.clear()
        run.diagnostic_omitted.clear()
        if run.receiving is not None:
            run.receiving.retire()
        if run.outbox is not None:
            run.outbox.retire()
        current = asyncio.current_task()
        for task in tuple(run.jobs):
            if task is not current:
                task.cancel()
        if run.maintenance is not None and run.maintenance is not current:
            run.maintenance.cancel()
        task = asyncio.create_task(self._close_run(run))
        task.add_done_callback(self._consume)
        self._closing.append(task)

    async def _close_run(self, run):
        current = asyncio.current_task()
        jobs = [task for task in tuple(run.jobs) if task is not current]
        await asyncio.gather(*jobs, return_exceptions=True)
        if run.maintenance is not None and run.maintenance is not current:
            await asyncio.gather(run.maintenance, return_exceptions=True)
        parts = [part for part in (run.receiving, run.outbox, run.handshake) if part is not None]
        results = await asyncio.gather(*(part.close() for part in parts), return_exceptions=True)
        if any(isinstance(result, BaseException) for result in results):
            self._failed.append(run)
            self._status = LifecycleStatus.CLOSE_FAILED

    async def _drain(self, *, retry_failed=False):
        if retry_failed:
            failed, self._failed = self._failed, []
            for run in failed:
                task = asyncio.create_task(self._close_run(run))
                task.add_done_callback(self._consume)
                self._closing.append(task)
        while self._closing:
            # A cancelled UI request must not cancel the resource cleanup owner.
            task = self._closing[0]
            await asyncio.shield(task)
            if task.done():
                self._closing.remove(task)

    async def stop(self):
        self._retire(LifecycleStatus.STOPPED)
        async with self._transition:
            await self._drain(retry_failed=True)
            await self._metadata.drain()
        return self.view

    def acknowledge_start_failure(self):
        if self._run is None and not self._failed and self._status in (
                LifecycleStatus.DEVICE_AUTHENTICATION_FAILED, LifecycleStatus.DEVICE_AUTHENTICATION_TIMEOUT,
                LifecycleStatus.FAILED):
            self._status = LifecycleStatus.STOPPED

    async def start(self, settings):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        login = session.context
        if AccountScope(settings.rest_url, login.scope.account_id) != login.scope:
            raise ApplicationContractError("Messaging settings must match the active login server")
        async with self._transition:
            if self._closed:
                raise ApplicationContractError("Messaging lifecycle is closed")
            await self._drain()
            await self._metadata.drain()
            if self._failed:
                return self.view
            if not self._auth.accepts(login.stamp):
                raise StaleOperationError()
            if self._run is not None and self._run.accepts(login.stamp):
                return self.view
            if self._permission_guard is not None and not self._permission_guard(login.stamp):
                self._status = LifecycleStatus.REVOKED
                return self.view
            if self._identity is None or self._security is None:
                self._status = LifecycleStatus.NOT_CONFIGURED
                return self.view
            if login.device_id is None:
                if self._status != LifecycleStatus.REVOKED:
                    self._status = LifecycleStatus.IDENTITY_UNAVAILABLE
                return self.view
            run = _Run(self, login.stamp)
            if self._runtime_guard_factory is not None:
                run.valid_identity = self._runtime_guard_factory(login.stamp)
            self._run, self._status = run, LifecycleStatus.STARTING
            try:
                identity = await self._invoke(run, lambda: self._identity.load_identity(login.scope))
                if type(identity) is not DeviceIdentity or (identity.scope, identity.device_id) != (login.scope, login.device_id):
                    self._retire(LifecycleStatus.IDENTITY_UNAVAILABLE)
                    await self._drain()
                    return self.view
                status = await self._invoke(run, lambda: self._metadata.run(
                    lambda: DeviceRepository(self._database, login.scope).get_status(login.device_id)))
                if status != "active":
                    self._retire(LifecycleStatus.REVOKED if status == "revoked" else LifecycleStatus.IDENTITY_UNAVAILABLE)
                    await self._drain()
                    return self.view
                transport = self._transport_factory(settings, event_sink=run)
                run.handshake = HandshakeService(login, identity, directory=self._directory, transport=transport,
                                                 security_provider=self._security, is_current=run.accepts, event_sink=run,
                                                 ignores=run.ignores, forgive=run.forgive)
                run.outbox = OutboxService(run.context, OutboxRepository(self._database, login.scope, self._stop_root), run.handshake,
                                          is_current=run.accepts, event_sink=run, archive=self._archive,
                                          delivery_guard=lambda context, user, device, replay=False: (
                                              (user, device) not in run.denied_peers and
                                              (self._permission_guard is None or self._permission_guard(
                                                  context, user, device, replay=replay))))
                run.receiving = ReceiveService(run.context, ReceiveRepository(self._database, login.scope), run.handshake,
                                               is_current=run.accepts, event_sink=run, archive=self._archive)
                await self._invoke(run, run.outbox.recover_interrupted)
                await self._invoke(run, run.receiving.recover_interrupted)
                await self._invoke(run, run.handshake.connect)
                run.connected = True
                self._status = LifecycleStatus.CONNECTED
                run.maintenance = asyncio.create_task(self._maintenance(run))
                run.maintenance.add_done_callback(self._consume)
                return self.view
            except (asyncio.CancelledError, StaleOperationError):
                if self._run is run:
                    self._retire(LifecycleStatus.STOPPED)
                raise
            except Exception:
                if self._run is run:
                    status = (self._status if self._status in (LifecycleStatus.DEVICE_AUTHENTICATION_FAILED,
                              LifecycleStatus.DEVICE_AUTHENTICATION_TIMEOUT) else LifecycleStatus.FAILED)
                    self._retire(status)
                await self._drain()
                return self.view

    async def _invoke(self, run, operation):
        if not run.accepts(run.context):
            raise StaleOperationError()
        task = asyncio.create_task(operation())
        run.jobs.add(task)
        task.add_done_callback(self._consume)
        try:
            await asyncio.wait({task})
            result = task.result()
            if not run.accepts(run.context):
                raise StaleOperationError()
            return result
        except asyncio.CancelledError:
            task.cancel()
            raise
        finally:
            # A cancellation-resistant child must stay owned until it exits.
            if task.done():
                run.jobs.discard(task)
            else:
                task.add_done_callback(run.jobs.discard)

    def _active(self):
        run = self._run
        if run is None or not run.accepts(run.context) or self._status != LifecycleStatus.CONNECTED:
            raise ApplicationContractError("Messaging is not ready")
        return run

    async def prepare_peer(self, username, device_id):
        run = self._active()
        if any(device == normalize_uuid(device_id) for _, device in run.denied_peers):
            raise ApplicationContractError("Peer trust was invalidated for this runtime")
        return await self._invoke(run, lambda: run.handshake.prepare_peer(username, device_id))

    async def handshake(self, username, device_id):
        run = self._active()
        if any(device == normalize_uuid(device_id) for _, device in run.denied_peers):
            raise ApplicationContractError("Peer trust was invalidated for this runtime")
        return await self._invoke(run, lambda: run.handshake.start_handshake(username, device_id))

    async def send(self, **intent):
        run = self._active()
        return await self._invoke(run, lambda: run.outbox.send(**intent))

    async def retry_send(self, local_id):
        run = self._active()
        return await self._invoke(run, lambda: run.outbox.retry(local_id))

    async def retry_receive_state(self, message_id):
        run = self._active()
        return await self._invoke(run, lambda: run.receiving.retry_state(message_id))

    async def retry_receive_pending(self, message_id):
        run = self._active()
        return await self._invoke(run, lambda: run.receiving.retry_pending(message_id))

    async def outbox_items(self):
        run = self._active()
        return await self._invoke(run, run.outbox.list_items)

    def session_snapshots(self):
        run = self._run
        return run.handshake.session_snapshots() if run is not None and run.accepts(run.context) and run.handshake is not None else ()

    def drain_events(self):
        run = self._run
        if run is None or not run.accepts(run.context):
            return ()
        events = tuple(run.events)
        run.events.clear()
        if run.diagnostic_omitted:
            counts = tuple((kind, run.diagnostic_omitted[kind]) for kind in DiagnosticKind
                           if kind in run.diagnostic_omitted)
            events += (DiagnosticSummary(run.context, counts),)
        run.diagnostic_seen.clear()
        run.diagnostic_omitted.clear()
        return events

    def drain_event_batch(self):
        run = self._run
        if run is None or not run.accepts(run.context):
            return MessagingBatch(None, None, ())
        return MessagingBatch(run.runtime_id, run.context, self.drain_events())

    def _discard_plaintext(self, run, predicate):
        for identifier, event in tuple(run.plaintext.items()):
            if predicate(event):
                run.plaintext.pop(identifier, None)
        run.events = deque(event for event in run.events if not isinstance(event, PlaintextReceived) or not predicate(event))

    async def close_session(self, session_id):
        run = self._active()
        sid = normalize_uuid(session_id)
        run.denied_sessions.add(sid)
        run.runtime_id = str(uuid.uuid4())
        self._discard_plaintext(run, lambda event: event.header.session_id == sid)
        await self._invoke(run, lambda: run.handshake.close_session(sid))
        await self._invoke(run, lambda: run.receiving.discard_sessions((sid,)))

    def prevent_traffic(self, *, local=False):
        """Synchronous retirement for an explicitly confirmed local action."""
        self._retire(LifecycleStatus.REVOKED if local else LifecycleStatus.STOPPED)

    async def drain_retired(self):
        await self._drain(retry_failed=True)
        await self._metadata.drain()
        if self._failed:
            raise ApplicationContractError("Retired messaging resources have not closed")

    async def invalidate_peer(self, peer_user_id, peer_device_id, *, stop_runtime=False, origin=None):
        """Explicit verified trust change; never call from an unsigned notice."""
        peer = normalize_uuid(peer_user_id), normalize_uuid(peer_device_id)
        self.prevent_peer(*peer, origin=origin)
        if self._run is None or origin is not None and self._run.context != origin:
            return
        run = self._active()
        if stop_runtime:
            self.prevent_traffic()
            await self._drain()
            return
        await self._invoke(run, lambda: run.handshake.invalidate_peer(*peer))
        await self._invoke(run, lambda: run.receiving.invalidate_peer(*peer))
        await self._invoke(run, lambda: run.outbox.invalidate_peer(*peer))

    def prevent_peer(self, peer_user_id, peer_device_id, *, origin=None):
        """Logical per-peer fence; keep other operations' runtime identity valid."""
        peer = normalize_uuid(peer_user_id), normalize_uuid(peer_device_id)
        run = self._run
        if run is None or origin is not None and run.context != origin or not run.accepts(run.context):
            return
        run.denied_peers.add(peer)
        self._discard_plaintext(run, lambda event: (event.header.sender_id, event.header.sender_device_id) == peer)
        run.events = deque(event for event in run.events if not isinstance(event, HandshakeProgress)
                           or (event.session.peer_user_id, event.session.peer_device_id) != peer)
        for service in (run.handshake, run.receiving, run.outbox):
            if service is not None:
                service.prevent_peer(*peer)

    async def cleanup_inactive(self):
        run = self._active()
        retired = await self._invoke(run, run.handshake.cleanup_inactive)
        if retired:
            run.runtime_id = str(uuid.uuid4())
        run.denied_sessions.update(retired)
        self._discard_plaintext(run, lambda event: event.header.session_id in run.denied_sessions)
        await self._invoke(run, lambda: run.receiving.discard_sessions(retired))
        return retired

    async def _maintenance(self, run):
        try:
            while run.accepts(run.context):
                await asyncio.sleep(self._interval)
                await self.cleanup_inactive()
        except (asyncio.CancelledError, StaleOperationError):
            pass
        except Exception:
            if self._run is run:
                self._retire(LifecycleStatus.FAILED)

    async def revoke_local_device(self, *, origin=None):
        """Caller must have independently confirmed local revocation."""
        async with self._transition:
            session = self._auth.current_session
            if session is None or origin is None and session.context.device_id is None:
                raise AuthenticationRequired()
            if origin is None:
                origin = session.context.stamp
            if (origin.device_id is None or (origin.scope, origin.login_id) != (session.context.scope, session.context.login_id)
                    or session.context.device_id not in (None, origin.device_id)):
                raise StaleOperationError()
            self._retire(LifecycleStatus.REVOKED)
            unbound = (self._auth.bind_device(session.context.stamp, None) if session.context.device_id is not None
                       else session.context.stamp)
            await self._drain()
            if not self._auth.accepts(unbound):
                raise StaleOperationError()
            await self._metadata.run(lambda: DeviceRepository(self._database, origin.scope).clear_current(origin.device_id, status="revoked", exact=True))
            if not self._auth.accepts(unbound):
                raise StaleOperationError()
            self._status = LifecycleStatus.REVOKED
            return self.view

    async def local_content(self, message_id):
        message_id = normalize_uuid(message_id)

        async def operation(context):
            if self._status == LifecycleStatus.REVOKED:
                return LocalContent(ContentStatus.REVOKED)
            run = self._run
            if run is not None and run.accepts(context.stamp) and message_id in run.plaintext:
                return LocalContent(ContentStatus.AVAILABLE, run.plaintext[message_id].plaintext)
            envelope = await self._metadata.run(lambda: MessageRepository(self._database, context.scope).get_message(message_id))
            return LocalContent(ContentStatus.NOT_FOUND if envelope is None else ContentStatus.MISSING_KEYS
                                if envelope.to_message_out()["version"] == 2 else ContentStatus.UNSUPPORTED)

        return await self._auth.run(operation)

    async def close(self):
        self._closed = True
        self._unsubscribe()
        view = await self.stop()
        await self._metadata.close()
        return view
