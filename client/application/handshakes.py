"""Coordinate directory/trust, one receive owner and ordered handshake writes.

Compose after M2-11 with an existing bound identity and a Member 3 provider.
Prepare peers explicitly before accepting their unsolicited init; an unknown
peer is never approved by parsing an inbound frame or by the synchronous key
resolver. All operations run on one application loop; crypto stays in the bridge.

The application owns this service and must close it at logout/reinitialization.
Fresh instances use fresh adapters/caches. UI wiring and full login/session
lifecycle orchestration remain separate tasks. Prepared application frames still
require the caller's durable Outbox before send_prepared; no retry occurs here.
"""

import asyncio
import math

from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError, LoginContext
from client.application.directory import PeerDeviceStatus
from client.application.events import FrameReceived
from client.application.frame_senders import STRANGERS, current_sender, frame_sender
from client.application.handshake_events import HandshakeFailure, HandshakeIssue
from client.application.identity import DeviceIdentity
from client.application.messaging_events import EncryptedFramePrepared, HandshakeProgress, PlaintextReceived, RemoteNotice
from client.domain.context import normalize_uuid
from client.integrations.handshake_security import TrustedKeyCache
from client.integrations.messaging import MessagingBridge, MessagingBridgeError
from client.transport.http_client import HttpResponseError, HttpTransportError


class HandshakeError(Exception):
    def __init__(self, reason: HandshakeFailure):
        self.reason = reason
        super().__init__("Handshake coordination failed: " + reason.value)


def _temporary(error):
    """No answer from the server: neither confirms the peer nor shows a change."""
    if isinstance(error, HttpResponseError):
        return error.status_code in (408, 429) or error.status_code >= 500
    return isinstance(error, HttpTransportError)


class _DeferredEvents:
    def publish(self, event):
        # Publish only after outgoing proofs are written and trust is checked.
        pass


class HandshakeService:
    def __init__(self, context: LoginContext, identity: DeviceIdentity, *, directory, transport,
                 security_provider=None, is_current, event_sink, handshake_timeout=30, send_timeout=10, trust_ttl=60,
                 ignores=lambda sender: False, forgive=lambda sender: None):
        if (type(context) is not LoginContext or context.device_id is None or type(identity) is not DeviceIdentity
                or (identity.scope, identity.device_id) != (context.scope, context.device_id)
                or not callable(is_current) or any(type(value) not in (int, float) or not math.isfinite(value)
                                                   or not 0 < value <= 300 for value in (handshake_timeout, send_timeout))):
            raise ApplicationContractError("Handshake coordination requires an existing bound identity and bounded timeouts")
        self._login, self._identity = context, identity
        self._directory, self._transport, self._security = directory, transport, security_provider
        self._guard, self._sink, self._ignores, self._forgive = is_current, event_sink, ignores, forgive
        self._timeout, self._send_timeout = handshake_timeout, send_timeout
        self._keys = TrustedKeyCache(context.stamp, is_current=is_current, ttl=trust_ttl)
        self._renewals = {}
        self._order = asyncio.Lock()
        self._bridge = None
        self._receiver = None
        self._message_router = None
        self._incoming_handler = None
        self._closed = False
        self._sessions, self._timers, self._ready = {}, {}, set()
        self._denied_peers = set()

    @property
    def context(self):
        return self._login.stamp

    def session_snapshots(self):
        """Application-loop metadata; actual sends always recheck core state."""
        self._check()
        return tuple(item for item in self._sessions.values()
                     if (item.peer_user_id, item.peer_device_id) not in self._denied_peers)

    def prevent_peer(self, user, device):
        """Fence one peer now; draining its crypto must not cancel the adapter."""
        peer = normalize_uuid(user), normalize_uuid(device)
        self._denied_peers.add(peer)
        self._keys.remove(*peer)
        for sid, item in self._sessions.items():
            if (item.peer_user_id, item.peer_device_id) == peer:
                self._ready.discard(sid)

    def _check_peer(self, user, device):
        if (user, device) in self._denied_peers:
            raise HandshakeError(HandshakeFailure.UNTRUSTED)

    def set_message_router(self, router):
        """Install one async pre-crypto router (True consumes, False passes).

        It runs outside the crypto/send lock so an Echo waiting for the Outbox
        transaction cannot deadlock with a send waiting for handshake ordering.
        """
        self._check(connected=False)
        if not callable(router) or (self._message_router is not None and self._message_router != router):
            raise ApplicationContractError("This connection already has a message router")
        self._message_router = router

    def clear_message_router(self, router):
        if self._message_router == router:
            self._message_router = None

    def set_incoming_handler(self, handler):
        """Install ciphertext-first receiving after Echo routing, before crypto."""
        self._check(connected=False)
        if not callable(handler) or (self._incoming_handler is not None and self._incoming_handler != handler):
            raise ApplicationContractError("This connection already has an incoming handler")
        self._incoming_handler = handler

    def clear_incoming_handler(self, handler):
        if self._incoming_handler == handler:
            self._incoming_handler = None

    async def verify_incoming(self, frame: FrameReceived):
        """Return verified plaintext without publishing; receiving owns DB order."""
        async with self._order:
            self._check()
            if type(frame) is not FrameReceived or frame.context != self.context:
                raise StaleOperationError()
            event = await self._bridge.receive_frame(frame)
            if not isinstance(event, PlaintextReceived):
                raise ApplicationContractError("Incoming processing did not produce authenticated plaintext")
            await self._validate_plaintext(event)
            return event

    async def _validate_plaintext(self, event):
        self._check()
        peer = (event.header.sender_id, event.header.sender_device_id)
        self._check_peer(*peer)
        lapsed = self._keys.resolve_key(self.context.scope, *peer) is None
        if event.header.session_id not in self._ready or lapsed:
            await self._invalidate_peer(*peer, HandshakeFailure.TRUST_UNCONFIRMED if lapsed
                                        else HandshakeFailure.TRUST_CHANGED)
            raise HandshakeError(HandshakeFailure.UNTRUSTED)

    def _check(self, *, connected=True):
        if not self._guard(self.context):
            self._keys.clear()
            raise StaleOperationError()
        if self._closed:
            raise HandshakeError(HandshakeFailure.CLOSED)
        if connected and self._bridge is None:
            raise HandshakeError(HandshakeFailure.NOT_READY)

    def _publish(self, event):
        self._check()
        try:
            self._sink.publish(event)
        except Exception:
            self._closed = True
            self._keys.clear()
            self._ready.clear()
            cleanup = asyncio.create_task(self.close())
            cleanup.add_done_callback(self._consume)
            raise HandshakeError(HandshakeFailure.EVENTS_FAILED) from None

    def _issue(self, reason, session_id=None):
        self._publish(HandshakeIssue(self.context, reason, session_id))

    @staticmethod
    def _consume(task):
        if not task.cancelled():
            task.exception()

    async def connect(self):
        """Fail closed before opening a socket if secure integration is absent."""
        async with self._order:
            self._check(connected=False)
            if self._bridge is not None:
                return
            if self._security is None:
                raise HandshakeError(HandshakeFailure.NOT_CONFIGURED)
            try:
                adapter = await self._security.create_adapter(self._identity, self._keys.resolve_key)
            except asyncio.CancelledError:
                raise
            except Exception:
                self._check(connected=False)
                raise HandshakeError(HandshakeFailure.PROVIDER_FAILED) from None
            if any(not callable(getattr(adapter, method, None)) for method in (
                    "start_handshake", "receive_frame", "encrypt_for_peer", "get_session_info", "abort_handshake",
                    "close_session", "invalidate_peer", "close")):
                raise HandshakeError(HandshakeFailure.PROVIDER_FAILED)
            self._bridge = MessagingBridge(self.context, adapter, is_current=self._guard, event_sink=_DeferredEvents())
            try:
                self._check()
                await self._transport.connect(self._login)
                self._check()
            except BaseException:
                await self._shutdown()
                raise
            self._receiver = asyncio.create_task(self._receive_loop())
            self._receiver.add_done_callback(self._consume)

    def _cancel_timer(self, sid):
        task = self._timers.pop(sid, None)
        if task is not None and task is not asyncio.current_task():
            task.cancel()

    async def _fail_session(self, sid, reason):
        self._ready.discard(sid)
        self._cancel_timer(sid)
        await self._bridge.abort_handshake(sid)
        await self._bridge.close_session(sid)
        self._sessions.pop(sid, None)
        self._issue(reason, sid)

    async def _invalidate_peer(self, user, device, reason=HandshakeFailure.TRUST_CHANGED):
        """End a peer's sessions; a lease that merely ran out is TRUST_UNCONFIRMED."""
        task = self._renewals.pop((user, device), None)
        if task is not None and task is not asyncio.current_task():
            task.cancel()
        self._keys.remove(user, device)
        for sid, snapshot in tuple(self._sessions.items()):
            if (snapshot.peer_user_id, snapshot.peer_device_id) == (user, device):
                await self._fail_session(sid, reason)
        await self._bridge.invalidate_peer(device)

    async def _confirm_again(self, pinned):
        """Extend the lease only on a fresh, matching answer; else return the reason."""
        peer, scope, task = (pinned.user_id, pinned.device_id), self.context.scope, asyncio.current_task()
        # Do not block unrelated sends or the receive loop on directory I/O.
        lookup = await self._directory.check_peer_device(pinned.username, pinned.device_id)
        self._check()
        current = lookup.value.candidate
        if (lookup.context != self.context or lookup.value.status != PeerDeviceStatus.CANDIDATE_AVAILABLE
                or current is None or (current.user_id, current.device_id) != peer
                or current.username != pinned.username or self._renewals.get(peer) is not task):
            return HandshakeFailure.TRUST_CHANGED
        approved = await self._security.confirm_key(scope, current)
        async with self._order:
            self._check()
            if (peer in self._denied_peers or self._renewals.get(peer) is not task
                    or current.x25519_public_key != pinned.x25519_public_key
                    or current.ed25519_public_key != pinned.ed25519_public_key
                    or not self._keys.matches(current, approved)):
                return HandshakeFailure.TRUST_CHANGED
            if self._keys.resolve_key(scope, *peer) is None:
                return HandshakeFailure.TRUST_UNCONFIRMED  # A matching answer, but after the lease.
            self._keys.install(current, approved)
            return None

    async def _renew_peer(self, pinned):
        """Renew halfway through each lease.

        An unreachable server is retried, but never past the current lease. Any
        other failure or a changed peer ends its sessions immediately.
        """
        peer, task = (pinned.user_id, pinned.device_id), asyncio.current_task()
        delay, reason = self._keys.refresh_interval, HandshakeFailure.TRUST_UNCONFIRMED
        while self._renewals.get(peer) is task:
            await asyncio.sleep(min(delay, self._keys.remaining(*peer)))
            try:
                self._check()
                if self._keys.resolve_key(self.context.scope, *peer) is None:
                    break
                failure = await self._confirm_again(pinned)
                if failure is not None:
                    reason = failure
                    break
                delay = self._keys.refresh_interval
            except Exception as error:
                if not _temporary(error):
                    reason = HandshakeFailure.TRUST_CHANGED
                    break
                delay = self._keys.retry_interval
                if isinstance(error, HttpResponseError) and error.status_code == 429 and error.retry_after is not None:
                    delay = max(delay, error.retry_after)
        async with self._order:
            if self._renewals.get(peer) is task and not self._closed and self._guard(self.context):
                await self._invalidate_peer(*peer, reason)

    async def _prepare_peer(self, username, device_id):
        self._check()
        try:
            device_id = normalize_uuid(device_id)
        except ValueError:
            raise ApplicationContractError("Peer device identifier must be a UUID") from None
        lookup = await self._directory.check_peer_device(username, device_id)
        self._check()
        if lookup.context != self.context:
            raise StaleOperationError()
        peer = lookup.value
        if peer.status != PeerDeviceStatus.CANDIDATE_AVAILABLE or peer.candidate is None:
            if peer.user is not None:
                await self._invalidate_peer(peer.user.id, device_id)
            raise HandshakeError(HandshakeFailure.PEER_UNAVAILABLE)
        candidate = peer.candidate
        self._check_peer(candidate.user_id, device_id)
        if candidate.username != username or candidate.device_id != device_id:
            raise HandshakeError(HandshakeFailure.UNTRUSTED)
        try:
            approved = await self._security.confirm_key(self.context.scope, candidate)
        except asyncio.CancelledError:
            raise
        except Exception:
            self._check()
            await self._invalidate_peer(candidate.user_id, device_id)
            raise HandshakeError(HandshakeFailure.PROVIDER_FAILED) from None
        self._check()
        self._check_peer(candidate.user_id, device_id)
        if approved is None or not self._keys.matches(candidate, approved):
            await self._invalidate_peer(candidate.user_id, device_id)
            raise HandshakeError(HandshakeFailure.UNTRUSTED if approved is None else HandshakeFailure.KEY_MISMATCH)
        previous = self._keys.resolve_key(self.context.scope, candidate.user_id, device_id)
        if previous is None:
            await self._invalidate_peer(candidate.user_id, device_id, HandshakeFailure.TRUST_UNCONFIRMED)
        elif not self._keys.matches(candidate, previous):
            await self._invalidate_peer(candidate.user_id, device_id)
        self._check_peer(candidate.user_id, device_id)
        self._keys.install(candidate, approved)
        self._forgive((candidate.user_id, device_id))
        binding = candidate.user_id, device_id
        previous_task = self._renewals.get(binding)
        if previous_task is not None:
            previous_task.cancel()
        task = asyncio.create_task(self._renew_peer(candidate))
        self._renewals[binding] = task
        task.add_done_callback(self._consume)
        return candidate

    async def prepare_peer(self, username, device_id):
        """REST and independent approval happen here, outside the crypto callback."""
        async with self._order:
            return await self._prepare_peer(username, device_id)

    async def start_handshake(self, username, device_id):
        async with self._order:
            peer = await self._prepare_peer(username, device_id)
            try:
                progress = await self._bridge.start_handshake(peer_user_id=peer.user_id, peer_device_id=peer.device_id)
            except MessagingBridgeError as error:
                reason = (HandshakeFailure.RESOURCE_LIMIT if error.reason == "resource_limit"
                          else HandshakeFailure.PROTOCOL_FAILED)
                self._issue(reason)
                raise HandshakeError(reason) from None
            return await self._handle(progress)

    async def _expire(self, sid):
        await asyncio.sleep(self._timeout)
        async with self._order:
            self._check()
            if sid in self._sessions and sid not in self._ready:
                await self._fail_session(sid, HandshakeFailure.TIMEOUT)

    async def _send(self, sid, raw, *, retire_session=True, peer=None):
        self._check()
        if peer is None:
            snapshot = self._sessions[sid]
            peer = snapshot.peer_user_id, snapshot.peer_device_id
        self._check_peer(*peer)
        try:
            await asyncio.wait_for(self._transport.send_frame(raw), self._send_timeout)
            self._check()
            self._check_peer(*peer)
        except (StaleOperationError, HandshakeError):
            raise
        except asyncio.CancelledError:
            if retire_session:
                await self._fail_session(sid, HandshakeFailure.SEND_FAILED)
            else:
                self._issue(HandshakeFailure.SEND_FAILED, sid)
            raise
        except Exception:
            # A locally failed/unknown write can include the final confirmation
            # after crypto already became ACTIVE. Close it in either case.
            if retire_session:
                await self._fail_session(sid, HandshakeFailure.SEND_FAILED)
            else:
                self._issue(HandshakeFailure.SEND_FAILED, sid)
            raise HandshakeError(HandshakeFailure.SEND_FAILED) from None

    async def _handle(self, event):
        self._check()
        if isinstance(event, HandshakeProgress):
            snapshot, sid = event.session, event.session.session_id
            if self._keys.resolve_key(self.context.scope, snapshot.peer_user_id, snapshot.peer_device_id) is None:
                await self._fail_session(sid, HandshakeFailure.UNTRUSTED)
                raise HandshakeError(HandshakeFailure.UNTRUSTED)
            self._sessions[sid] = snapshot
            if sid not in self._timers and sid not in self._ready:
                self._timers[sid] = asyncio.create_task(self._expire(sid))
                self._timers[sid].add_done_callback(self._consume)
            if event.outgoing_frame is not None:
                await self._send(sid, event.outgoing_frame)
            self._check_peer(snapshot.peer_user_id, snapshot.peer_device_id)
            if snapshot.state == "active":
                self._ready.add(sid)
                self._cancel_timer(sid)
            # No raw outgoing proof goes to the UI, and ACTIVE is published only
            # after the final local proof was written. Peer delivery is unproven.
            event = HandshakeProgress(self.context, snapshot, None)
        elif isinstance(event, PlaintextReceived):
            await self._validate_plaintext(event)
        elif isinstance(event, RemoteNotice):
            if event.kind == "error" and event.code == "device_offline" and event.ref is None:
                # Key-exchange errors have no message reference. Do not infer an
                # affected session, revoke trust or change cryptographic state.
                self._issue(HandshakeFailure.PEER_UNAVAILABLE)
        self._publish(event)
        return event

    def _budget(self, frame):
        """Whose rejection budget this frame uses: a trusted device has its own."""
        sender = frame_sender(self.context, frame.raw_frame)
        if sender is None or self._keys.resolve_key(self.context.scope, *sender) is not None:
            return sender
        return STRANGERS

    async def _route(self, frame):
        router = self._message_router
        if router is not None:
            handled = await router(frame)
            self._check()
            if type(handled) is not bool:
                raise ApplicationContractError("Message router must return a routing decision")
            if handled:
                return
        handler = self._incoming_handler
        if handler is not None:
            handled = await handler(frame)
            self._check()
            if type(handled) is not bool:
                raise ApplicationContractError("Incoming handler must return a routing decision")
            if handled:
                return
        async with self._order:
            self._check()
            if type(frame) is not FrameReceived or frame.context != self.context:
                raise StaleOperationError()
            try:
                event = await self._bridge.receive_frame(frame)
                await self._handle(event)
            except MessagingBridgeError as error:
                if error.kind != "protocol":
                    raise
                self._issue(HandshakeFailure.RESOURCE_LIMIT if error.reason == "resource_limit"
                            else HandshakeFailure.PROTOCOL_FAILED)
            except HandshakeError as error:
                if error.reason != HandshakeFailure.SEND_FAILED:
                    self._issue(error.reason)

    async def _receive_loop(self):
        try:
            while True:
                frame = await self._transport.receive_frame()
                self._check()
                if type(frame) is not FrameReceived or frame.context != self.context:
                    raise StaleOperationError()
                sender = self._budget(frame)
                if self._ignores(sender):
                    continue
                token = current_sender.set(sender)
                try:
                    await self._route(frame)
                finally:
                    current_sender.reset(token)
        except (asyncio.CancelledError, StaleOperationError):
            pass
        except Exception:
            if not self._closed and self._guard(self.context):
                self._issue(HandshakeFailure.CONNECTION_LOST)
        finally:
            async with self._order:
                await self._shutdown()

    async def _require_ready(self, sid, user, device):
        self._check()
        self._check_peer(user, device)
        if sid not in self._ready:
            raise HandshakeError(HandshakeFailure.NOT_READY)
        info = await self._bridge.get_session_info(sid)
        self._check_peer(user, device)
        if (info.state != "active" or (info.peer_user_id, info.peer_device_id) != (user, device)
                or self._keys.resolve_key(self.context.scope, user, device) is None):
            await self._fail_session(sid, HandshakeFailure.NOT_READY)
            raise HandshakeError(HandshakeFailure.NOT_READY)

    async def prepare_message(self, *, session_id, peer_user_id, peer_device_id, plaintext):
        """Prepare only. M2-13 must persist this exact frame before sending it."""
        async with self._order:
            await self._require_ready(session_id, peer_user_id, peer_device_id)
            prepared = await self._bridge.encrypt_for_peer(session_id=session_id, peer_user_id=peer_user_id,
                                                           peer_device_id=peer_device_id, plaintext=plaintext)
            self._check_peer(peer_user_id, peer_device_id)
            return prepared

    async def close_session(self, session_id):
        sid = normalize_uuid(session_id)
        async with self._order:
            self._check()
            self._ready.discard(sid)
            self._cancel_timer(sid)
            await self._bridge.abort_handshake(sid)
            await self._bridge.close_session(sid)
            self._sessions.pop(sid, None)

    async def invalidate_peer(self, peer_user_id, peer_device_id):
        user, device = normalize_uuid(peer_user_id), normalize_uuid(peer_device_id)
        self.prevent_peer(user, device)
        async with self._order:
            self._check()
            await self._invalidate_peer(user, device)

    async def cleanup_inactive(self):
        """Reconcile local gates against public session info after core cleanup."""
        async with self._order:
            self._check()
            before = set(self._sessions)
            await self._bridge.cleanup_inactive()
            untrusted = set()
            for sid in tuple(self._sessions):
                try:
                    info = await self._bridge.get_session_info(sid)
                except MessagingBridgeError as error:
                    if error.kind != "protocol":
                        raise
                    info = None
                if info is None or info.state in ("closed", "expired"):
                    self._sessions.pop(sid, None)
                    self._ready.discard(sid)
                    self._cancel_timer(sid)
                else:
                    self._sessions[sid] = info
                    if self._keys.resolve_key(self.context.scope, info.peer_user_id, info.peer_device_id) is None:
                        untrusted.add((info.peer_user_id, info.peer_device_id))
            for peer in untrusted:
                await self._invalidate_peer(*peer, HandshakeFailure.TRUST_UNCONFIRMED)
            return tuple(sorted(before - self._sessions.keys()))

    async def send_prepared(self, frame: EncryptedFramePrepared):
        async with self._order:
            self._check()
            if type(frame) is not EncryptedFramePrepared or frame.context != self.context:
                raise StaleOperationError()
            await self._require_ready(frame.session_id, frame.peer_user_id, frame.peer_device_id)
            await self._send(frame.session_id, frame.raw_frame)

    async def replay_prepared(self, frame: EncryptedFramePrepared):
        """Write an archived frame unchanged after fresh peer/session readiness.

        The old encryption session need not exist locally. A current active
        session to the same peer/device and independent trust are required as a
        delivery gate; its keys/sequence never replace those in the old frame.
        This cannot guarantee that a restarted peer still has the old keys.
        """
        async with self._order:
            self._check()
            if type(frame) is not EncryptedFramePrepared or frame.context != self.context:
                raise StaleOperationError()
            candidates = [sid for sid in self._ready if (
                self._sessions[sid].peer_user_id, self._sessions[sid].peer_device_id
            ) == (frame.peer_user_id, frame.peer_device_id)]
            if not candidates:
                raise HandshakeError(HandshakeFailure.NOT_READY)
            await self._require_ready(candidates[-1], frame.peer_user_id, frame.peer_device_id)
            await self._send(frame.session_id, frame.raw_frame, retire_session=frame.session_id in self._sessions,
                             peer=(frame.peer_user_id, frame.peer_device_id))

    async def _shutdown(self):
        self._closed = True
        for task in self._renewals.values():
            task.cancel()
        self._renewals.clear()
        self._keys.clear()
        self._ready.clear()
        for sid in tuple(self._timers):
            self._cancel_timer(sid)
        self._sessions.clear()
        try:
            await self._transport.close()
        finally:
            if self._bridge is not None:
                await self._bridge.close()

    async def close(self):
        """Stop the sole reader and discard all connection-local trust/state."""
        receiver = self._receiver
        if receiver is not None and receiver is not asyncio.current_task():
            receiver.cancel()
            await asyncio.gather(receiver, return_exceptions=True)
        async with self._order:
            await self._shutdown()
