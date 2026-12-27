"""Explicit, login-bound trust decisions using P3 public operations only."""

import asyncio
import threading
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass
from enum import StrEnum

from client.application.auth import AuthenticationRequired, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.directory import DeviceAvailability, DeviceCandidate
from client.application.identity import DeviceIdentity
from client.application.storage_work import StorageWork
from client.device.identity import DeviceError, device_fingerprints
from client.device.trust import Fingerprints, TrustError, TrustState, candidate_fingerprints
from client.storage.trust import TrustRepository
from client.storage.migrations import LocalDatabaseError

# Display state for PeerTrust.needs_name; never stored.
NEEDS_NAME = "needs_name"


class TrustStatus(StrEnum):
    NOT_CONFIGURED = "not_configured"
    LOCKED = "locked"
    FIRST_USE = "first_use"
    READY = "ready"
    UNAVAILABLE = "unavailable"


class TrustActionError(ApplicationContractError):
    def __init__(self, kind):
        self.kind = kind
        super().__init__("Trust operation requires renewed verification")


@dataclass(frozen=True, slots=True, repr=False)
class TrustView:
    status: TrustStatus
    local_fingerprints: Fingerprints | None = None


@dataclass(frozen=True, slots=True, repr=False)
class TrustRow:
    candidate: DeviceCandidate
    state: str
    revision: int = 0


@dataclass(frozen=True, slots=True, repr=False)
class TrustListing:
    rows: tuple[TrustRow, ...]
    stopped: bool = False
    runtime_id: str | None = None


@dataclass(frozen=True, slots=True, repr=False)
class TrustInspection:
    view: TrustView
    username: str
    row: TrustRow
    fingerprints: Fingerprints
    ticket: str | None = None
    stopped: bool = False


@dataclass(frozen=True, slots=True, repr=False)
class _Decision:
    context: object
    grant: object
    username: str
    row: TrustRow
    deadline: float


class TrustService:
    def __init__(self, auth, database, directory, runtime, halt):
        self._auth, self._database, self._directory, self._runtime, self._halt = auth, database, directory, runtime, halt
        self._serial, self._storage = asyncio.Lock(), StorageWork()
        self._tickets = OrderedDict()
        self._closed = False
        self.key_change_handler = None
        self._unsubscribe = auth.subscribe_invalidation(self._tickets.clear)

    async def drain(self):
        await self._storage.drain()

    @property
    def decision_lock(self):
        return self._serial

    async def close(self):
        self._closed = True
        self._tickets.clear()
        self._unsubscribe()
        await self._storage.close()

    def cancel(self, ticket):
        self._tickets.pop(ticket, None)

    async def view(self, *, origin=None):
        return await self._run("view", origin=origin)

    async def initialize(self, *, origin=None):
        return await self._run("initialize", origin=origin)

    async def listing(self, devices, *, origin=None):
        if type(devices) is not tuple or len(devices) > 256 or any(type(item) is not DeviceCandidate for item in devices):
            raise ApplicationContractError("Invalid trust candidates")
        return await self._run("listing", origin=origin, devices=devices)

    async def inspect(self, username, device_id, *, origin=None):
        return await self._run("inspect", origin=origin, username=username, device_id=device_id)

    async def approve(self, ticket, expected, *, confirmed=False, origin=None):
        if type(ticket) is not str or type(expected) is not Fingerprints or confirmed is not True:
            raise TrustActionError("evidence")
        return await self._run("approve", origin=origin, ticket=ticket, expected=expected)

    async def _observe(self, context, candidate):
        policy = self._runtime.policy
        if policy is not None and policy.peer_denied(context, candidate.user_id, candidate.device_id):
            data = policy._states[context.scope]["peers"].get(context.device_id, {})
            from client.storage.revocations import peer_key
            state = "revoked" if data.get(peer_key(candidate.user_id, candidate.device_id), False) else "revocation_pending"
            return TrustRow(candidate, state)
        async def operation(store, resolver):
            await resolver.confirm_key(context.scope, candidate)
            return await store.lookup(candidate.user_id, candidate.device_id)
        record = await self._runtime.trust_operation(context, operation)
        if record is not None and record.state is TrustState.KEY_CHANGED and self.key_change_handler is not None:
            await self.key_change_handler(context, candidate)
        if record is None:
            return TrustRow(candidate, TrustState.UNVERIFIED.value, 0)
        return TrustRow(candidate, NEEDS_NAME if record.needs_name else record.state.value, record.revision)

    async def _run(self, action, *, origin=None, devices=(), username=None, device_id=None, ticket=None, expected=None):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        context = session.context.stamp
        if self._closed or origin is not None and origin != context:
            raise StaleOperationError()
        cancelled = threading.Event()
        grant = self._runtime.key_access.token_for(context) if self._runtime else None

        def guard():
            if (cancelled.is_set() or self._closed or not self._auth.accepts(context)
                    or self._runtime is not None and self._runtime.key_access.token_for(context) is not grant):
                raise StaleOperationError()

        async def view():
            guard()
            if self._runtime is None:
                return TrustView(TrustStatus.NOT_CONFIGURED)
            if context.device_id is None or grant is None:
                return TrustView(TrustStatus.LOCKED)
            await self._runtime.drain()
            await self._runtime.prepare(context)
            identity = await self._runtime.load_identity(context.scope)
            material = await self._runtime.key_access.load_material(context.scope)
            guard()
            if (type(identity) is not DeviceIdentity or identity.device_id != context.device_id
                    or material is None or (identity.x25519_key_ref, identity.ed25519_key_ref) !=
                    (material.x25519_key_ref, material.ed25519_key_ref)):
                raise DeviceError("Local identity unavailable")
            fingerprints = Fingerprints(*device_fingerprints(context.scope, material))
            repository = TrustRepository(self._database, context.scope, context.device_id)
            started = await self._storage.run(repository.started)
            try:
                await self._runtime.trust_operation(context, lambda store, _: store.lookup(context.scope.account_id, context.device_id))
            except TrustError:
                if started:
                    await self._halt()
                return TrustView(TrustStatus.UNAVAILABLE if started else TrustStatus.FIRST_USE, fingerprints)
            if not started:
                await self._storage.run(lambda: repository.mark(session.user.username, guard))
            guard()
            return TrustView(TrustStatus.READY, fingerprints)

        async def operation(login):
            target_username, target_device = username, device_id
            async with self._serial:
                await self.drain()
                guard()
                current = await view()
                guard()
                if action == "view":
                    return current
                if action == "initialize":
                    if current.status is not TrustStatus.FIRST_USE:
                        raise TrustActionError("unavailable")
                    await self._halt()
                    guard()
                    repository = TrustRepository(self._database, context.scope, context.device_id)
                    if not await self._storage.run(lambda: repository.mark(session.user.username, guard, exclusive=True)):
                        raise TrustActionError("unavailable")
                    guard()
                    await self._runtime.prepare(context)
                    await self._runtime.trust_operation(context, lambda store, _: store.initialize())
                    guard()
                    return TrustView(TrustStatus.READY, current.local_fingerprints)
                if action == "listing":
                    rows, stopped = [], current.status is TrustStatus.UNAVAILABLE
                    for candidate in devices:
                        if (current.local_fingerprints is not None and
                                (candidate.user_id, candidate.device_id) == (context.scope.account_id, context.device_id)):
                            state = "local" if current.local_fingerprints == candidate_fingerprints(candidate) else "key_changed"
                            row = TrustRow(candidate, state)
                        elif current.status is TrustStatus.READY:
                            row = await self._observe(context, candidate)
                        else:
                            row = TrustRow(candidate, current.status.value)
                        guard()
                        rows.append(row)
                        if row.state == TrustState.KEY_CHANGED.value:
                            # Stop on detection, before querying another device.
                            await self._halt()
                            guard()
                            stopped = True
                            await self._runtime.prepare(context)
                    if stopped:
                        await self._halt()
                        guard()
                    return TrustListing(tuple(rows), stopped)
                if action == "inspect" and current.status is not TrustStatus.READY:
                    checked = await self._directory.check_peer_device(target_username, target_device)
                    guard()
                    candidate = checked.value.candidate
                    if candidate is None:
                        raise TrustActionError("stale")
                    return TrustInspection(current, target_username, TrustRow(candidate, current.status.value),
                                           candidate_fingerprints(candidate))
                if current.status is not TrustStatus.READY:
                    raise TrustActionError("unavailable")
                if action == "approve":
                    decision = self._tickets.pop(ticket, None)
                    if (decision is None or decision.context != context or decision.grant is not grant
                            or time.monotonic() >= decision.deadline):
                        raise TrustActionError("stale")
                    target_username, target_device = decision.username, decision.row.candidate.device_id
                checked = await self._directory.check_peer_device(target_username, target_device)
                guard()
                candidate = checked.value.candidate
                if candidate is None:
                    await self._halt()
                    raise TrustActionError("stale")
                row = await self._observe(context, candidate)
                guard()
                if row.state == TrustState.KEY_CHANGED.value:
                    await self._halt()
                    guard()
                if action == "approve":
                    old = decision.row
                    if (row.candidate != old.candidate or row.revision != old.revision or row.state != old.state):
                        await self._halt()
                        raise TrustActionError("stale")
                    # Retire old sessions before authorizing a new key binding.
                    await self._halt()
                    guard()
                    await self._runtime.prepare(context)
                    try:
                        record = await self._runtime.trust_operation(context,
                            lambda store, _: store.approve(candidate, expected, revision=row.revision))
                    except TrustError:
                        raise TrustActionError("evidence") from None
                    guard()
                    row = TrustRow(candidate, record.state.value, record.revision)
                new_ticket = None
                if (action == "inspect" and row.state in (TrustState.UNVERIFIED.value, TrustState.KEY_CHANGED.value, NEEDS_NAME)
                        and (candidate.user_id, candidate.device_id) != (context.scope.account_id, context.device_id)):
                    new_ticket = str(uuid.uuid4())
                    while len(self._tickets) >= 64:
                        self._tickets.popitem(last=False)
                    self._tickets[new_ticket] = _Decision(context, grant, target_username, row, time.monotonic() + 120)
                return TrustInspection(current, target_username, row, candidate_fingerprints(candidate), new_ticket,
                                       row.state == TrustState.KEY_CHANGED.value or action == "approve")

        try:
            return await self._auth.run(operation)
        except (asyncio.CancelledError, StaleOperationError):
            raise
        except (DeviceError, LocalDatabaseError):
            if self._runtime is not None:
                await self._halt()
            raise TrustActionError("unavailable") from None
        finally:
            cancelled.set()
