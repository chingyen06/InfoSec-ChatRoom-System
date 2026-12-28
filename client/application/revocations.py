"""Confirmed local stop intents, independently reported SDK/REST completion."""

import asyncio
import time
import uuid
from dataclasses import dataclass, replace

from client.application.auth import AuthenticatedResult, AuthenticationRequired, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.directory import parse_own_device
from client.application.identity import DeviceIdentity
from client.device.trust import TrustError, TrustState
from client.storage.device_keys import DeviceKeyRepository
from client.storage.revocations import RevocationRepository, peer_key


class RevocationError(ApplicationContractError):
    pass


@dataclass(frozen=True, slots=True, repr=False)
class RevocationView:
    kind: str
    user_id: str
    device_id: str | None
    keys: bool = False
    metadata: bool = False
    server: str = "not_requested"
    trust: bool = False
    accepted: bool = False
    can_revoke: bool = False
    requires_secret: bool = False
    ticket: str | None = None
    revision: int | None = None
    fingerprints: object = None


@dataclass(frozen=True, slots=True, repr=False)
class _PeerDecision:
    context: object
    grant: object
    user_id: str
    device_id: str
    record: object
    store: object
    deadline: float


class RevocationService:
    def __init__(self, auth, database, runtime, lifecycle, trust):
        self._auth, self._database, self._runtime, self._lifecycle, self._trust = auth, database, runtime, lifecycle, trust
        self._pending, self._tickets = set(), {}
        self._serial = asyncio.Lock()
        self._closed = False
        self._unsubscribe = auth.subscribe_invalidation(self._tickets.clear)

    @property
    def policy(self):
        return self._runtime.policy if self._runtime else None

    def _origin(self, origin):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        if self._closed or origin is not None and origin != session.context.stamp:
            raise StaleOperationError()
        if self._runtime is None:
            raise RevocationError("Device operations are not configured")
        return session.context.stamp, session.user.username

    def _same_login(self, context):
        session = self._auth.current_session
        return (session is not None and (session.context.scope, session.context.login_id) == (context.scope, context.login_id))

    def _guard(self, context):
        if not self._same_login(context):
            raise StaleOperationError()

    def _finished(self, task):
        self._pending.discard(task)
        if not task.cancelled():
            task.exception()

    async def _owned(self, operation):
        task = asyncio.create_task(operation)
        self._pending.add(task)
        task.add_done_callback(self._finished)
        return await asyncio.shield(task)

    async def drain(self):
        while self._pending:
            await asyncio.wait(tuple(self._pending))

    async def close(self):
        self._closed = True
        self._tickets.clear()
        self._unsubscribe()
        await self.drain()

    def _result(self, context, value):
        self._guard(context)
        return AuthenticatedResult(self._auth.current_session.context.stamp, value)

    def _local_view(self, context, device, item, *, unlocked=False):
        return RevocationView("local", context.scope.account_id, device,
            keys=item.get("keys", False), metadata=item.get("metadata", False), server=item.get("server", "not_requested"),
            accepted=bool(item), can_revoke=device is not None,
            requires_secret=not item.get("keys", False) and not unlocked)

    async def local_view(self, *, origin=None):
        context, _ = self._origin(origin)
        data = await self.policy.refresh(context.scope)
        record = await self.policy._storage.run(lambda: DeviceKeyRepository(self._database, context.scope).read())
        self._guard(context)
        device = context.device_id or (next(reversed(data["locals"])) if data["locals"] else record.device_id)
        return self._result(context, self._local_view(context, device, data["locals"].get(device, {}),
            unlocked=self._runtime.key_access.is_unlocked(context)))

    async def revoke_local(self, device_id, *, confirmed=False, server=False, secret=None, origin=None):
        context, username = self._origin(origin)
        if confirmed is not True or type(server) is not bool or device_id is None:
            raise RevocationError("Explicit device revocation confirmation required")
        if context.device_id is not None and context.device_id != device_id:
            raise StaleOperationError()
        return await self._owned(self._revoke_local(context, username, device_id, server, secret))

    async def _revoke_local(self, context, username, device, server, secret):
        async with self._serial:
            self._guard(context)
            self._lifecycle.prevent_traffic(local=True)
            self._runtime.retire(keep_context=True)
            grant = None
            repository = RevocationRepository(self._database, context.scope)
            try:
                data = await self.policy.refresh(context.scope)
                self._guard(context)
                item = data["locals"].get(device)
                if secret is not None:
                    grant = self._runtime.key_access.unlock(context, secret)
                provider = None
                if item:
                    identity = DeviceIdentity(context.scope, device, item["x_ref"], item["e_ref"])
                    if not item["keys"]:
                        provider = self._runtime.key_access.provider_for(context)
                else:
                    identity = await self._runtime.key_access.load_identity(context.scope)
                    self._guard(context)
                    if type(identity) is not DeviceIdentity or identity.device_id != device:
                        raise StaleOperationError()
                    provider = self._runtime.key_access.provider_for(context)
                self.policy.block_local(context.scope, device)
                await self.policy.stop(context, "local", context.scope.account_id, device,
                                       identity=identity, guard=lambda: self._guard(context))
                try:
                    data = await self.policy._storage.run(lambda: repository.begin_local(
                        username, identity, server, lambda: self._guard(context)))
                except Exception:
                    # No SDK/REST mutation starts before durable acceptance.
                    data = await self.policy.refresh(context.scope)
                    return self._result(context, self._local_view(context, device, data["locals"][device]))
                item = data["locals"][device]
                try:
                    if self._same_login(context):
                        await self._lifecycle.revoke_local_device(origin=replace(context, device_id=device))
                        await self.policy._storage.run(lambda: repository.complete_local(username, device, "metadata"))
                except Exception:
                    pass
                try:
                    if not item["keys"] and provider is not None:
                        await provider.revoke(identity)
                        await self.policy._storage.run(lambda: repository.complete_local(username, device, "keys"))
                except Exception:
                    pass
                if server and self._same_login(context):
                    try:
                        response = await self._auth.request("DELETE", "/devices/" + device)
                        revoked = parse_own_device(response.value, context.scope.account_id)
                        if revoked.device_id != device or revoked.availability.value != "revoked":
                            raise RevocationError("Server revocation not confirmed")
                        await self.policy._storage.run(lambda: repository.complete_local(username, device, "server"))
                    except Exception:
                        pass
                data = await self.policy.refresh(context.scope)
                return self._result(context, self._local_view(context, device, data["locals"][device]))
            finally:
                # A captured old provider never gets a later login's secret.
                if grant is not None:
                    self._runtime.key_access.clear(grant)
                elif self._same_login(context):
                    self._runtime.key_access.clear()
                await self._lifecycle.drain_retired()
                await self._runtime.drain(retry_failed=True)

    async def peer_view(self, user, device, *, origin=None):
        context, _ = self._origin(origin)
        if context.device_id is None or (user, device) == (context.scope.account_id, context.device_id):
            raise RevocationError("A distinct peer device is required")
        await self._runtime.prepare(context)
        store = await self._runtime.trust_store(context)
        record = await self._runtime.trust_operation(context, lambda store, _: store.lookup(user, device))
        data = await self.policy.refresh(context.scope)
        self._guard(context)
        accepted = peer_key(user, device) in data["peers"].get(context.device_id, {})
        complete = data["peers"].get(context.device_id, {}).get(peer_key(user, device), False)
        if record is None and not accepted:
            raise RevocationError("No local trust decision exists for this peer")
        ticket = str(uuid.uuid4())
        while len(self._tickets) >= 64:
            self._tickets.pop(next(iter(self._tickets)))
        self._tickets[ticket] = _PeerDecision(context, self._runtime.key_access.token_for(context), user, device,
                                             record, store, time.monotonic() + 120)
        return self._result(context, RevocationView("peer", user, device, trust=complete, accepted=accepted,
            can_revoke=True, ticket=ticket, revision=record.revision if record else None,
            fingerprints=record.fingerprints if record else None))

    async def revoke_peer(self, ticket, *, confirmed=False, origin=None):
        context, username = self._origin(origin)
        if confirmed is not True:
            raise RevocationError("Explicit trust revocation confirmation required")
        decision = self._tickets.pop(ticket, None)
        if (decision is None or decision.context != context or time.monotonic() >= decision.deadline
                or decision.grant is not self._runtime.key_access.token_for(context)):
            raise StaleOperationError()
        return await self._owned(self._revoke_peer(context, username, decision))

    async def _revoke_peer(self, context, username, decision):
        async with self._trust.decision_lock:
            self._guard(context)
            try:
                current = await self._runtime.trust_operation(context,
                    lambda store, _: store.lookup(decision.user_id, decision.device_id))
            except TrustError:
                await self._stop_unavailable_trust(context)
                raise
            self._guard(context)
            if current != decision.record:
                raise StaleOperationError()
            self.policy.block_peer(context, decision.user_id, decision.device_id)
            self._lifecycle.prevent_peer(decision.user_id, decision.device_id, origin=context)
            repository = RevocationRepository(self._database, context.scope)
            recorded = False
            try:
                await self.policy.stop(context, "peer", decision.user_id, decision.device_id, guard=lambda: self._guard(context))
                try:
                    await self.policy._storage.run(lambda: repository.peer(username, context.device_id,
                        decision.user_id, decision.device_id, guard=lambda: self._guard(context)))
                    recorded = True
                except Exception:
                    pass  # The independent stop is durable; SDK completion remains pending.
            finally:
                await self._lifecycle.invalidate_peer(decision.user_id, decision.device_id, origin=context)
                try:
                    await self._runtime.trust_operation(context,
                        lambda store, _: store.suspend_peer(decision.user_id, decision.device_id))
                except TrustError:
                    await self._stop_unavailable_trust(context)
                    raise
            if not recorded:
                return self._result(context, RevocationView("peer", decision.user_id, decision.device_id, accepted=True, can_revoke=True))
            try:
                await self._runtime.trust_operation(context,
                    lambda store, _: store.deny(decision.user_id, decision.device_id, TrustState.REVOKED))
                await self.policy._storage.run(lambda: repository.peer(username, context.device_id,
                    decision.user_id, decision.device_id, complete=True))
            except TrustError:
                # TrustStore invalidates all provider leases on any access failure.
                # Its public error does not distinguish corruption from unavailable storage.
                await self._stop_unavailable_trust(context)
            except Exception:
                pass
            data = await self.policy.refresh(context.scope)
            return self._result(context, RevocationView("peer", decision.user_id, decision.device_id, accepted=True,
                trust=data["peers"][context.device_id][peer_key(decision.user_id, decision.device_id)], can_revoke=True))

    async def _stop_unavailable_trust(self, context):
        if not self._same_login(context):
            return
        self._lifecycle.prevent_traffic()
        self._runtime.retire(keep_context=True)
        await self._lifecycle.drain_retired()
        await self._runtime.drain(retry_failed=True)

    async def key_changed(self, context, candidate):
        self.policy.block_peer(context, candidate.user_id, candidate.device_id, replay_only=True)
        self._lifecycle.prevent_traffic()
        self._runtime.retire(keep_context=True)
        session = self._auth.current_session
        self._guard(context)
        repository = RevocationRepository(self._database, context.scope)
        await self.policy.stop(context, "replay", candidate.user_id, candidate.device_id, guard=lambda: self._guard(context))
        await self.policy._storage.run(lambda: repository.peer(session.user.username, context.device_id,
            candidate.user_id, candidate.device_id, replay_only=True, guard=lambda: self._guard(context)))
