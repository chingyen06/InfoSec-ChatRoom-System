"""Worker-owned, one-dialog recovery using an independently verified device pair."""

import asyncio
from time import time
from dataclasses import dataclass
from hashlib import sha256
from threading import Event
from uuid import UUID, uuid4

from client.application.recovery_transfer import TransferDecision, TransferReview
from client.application.storage_work import StorageWork
from client.crypto.serialization import decode_base64, encode_base64
from client.device._recovery_wire import RecoveryAuthority, RecoveryTerms, _identifier, _load, digest, require
from client.device.identity import device_fingerprints
from client.device.key_transfer import TransferSource, TransferTarget
from client.device.trust import Fingerprints, TrustState
from client.integrations.recovery_repository import RecoveryRepositoryAdapter
from client.protocol.canonical import canonical_json_bytes, strict_json_loads
from client.recovery.adapters.local_storage import LocalFileBackupStorage, validate_backup_ref
from client.recovery.models import RecoveryMode, RecoveryRequest, RecoveryRequestStatus, utcnow
from client.recovery.recovery import RecoveryManager
from client.transport.http_client import HttpClient
from client.transport.recovery_relay import RecoveryRelay


@dataclass(frozen=True, slots=True)
class TransferReply:
    stage: str
    code: str = ""
    review: TransferReview | None = None
    count: int = 0
    omitted: int = 0


def _decode(code):
    require(type(code) is str and 0 < len(code) <= 22000)
    raw = decode_base64(code)
    require(encode_base64(raw) == code)
    return raw


class _Session:
    def __init__(self, app, login, dialog):
        self.app, self.ctx, self.dialog = app, login.stamp, dialog
        self.run = app._messaging._run
        require(self.run is not None and self.run.connected and self.run.accepts(self.ctx))
        self.transport = self.run.handshake._transport
        self.socket = self.transport._run.socket
        require(self.socket is not None and self.ctx.scope.server_url.startswith("https://"))
        self.stopped = Event()
        self.cancelling = False
        self.timeout = None
        self.terms = self.ref = self.operation = self.decision = None
        self.stage = "new"
        self.transport.frame_observer = self.observe

    def observe(self, raw):
        if self.terms is None or len(raw) > 4096:
            return False
        try:
            data = strict_json_loads(raw.encode() if isinstance(raw, str) else raw)
            if (data.get("type") == "error" and data.get("detail") == self.terms.grant_id
                    and data.get("code") in ("recovery_cancelled", "recovery_revoked", "recovery_expired")):
                if not (self.cancelling and data['code'] == 'recovery_cancelled'):
                    self.app._transfer.retire(self)
                return True
        except (TypeError, ValueError, AttributeError):
            pass
        return False

    def stop(self):
        self.stopped.set()
        if self.timeout is not None:
            self.timeout.cancel()
        if self.transport.frame_observer == self.observe:
            self.transport.frame_observer = None

    def current(self, ctx, connection, peer, authority):
        active = self.transport._run
        return (not self.stopped.is_set() and self.ctx == ctx and self.run.accepts(ctx) and self.run.connected
                and active is not None and self.transport._active(active) and active.socket is self.socket
                and self.app._revocation_policy.allowed(ctx, ctx.scope.account_id, peer)
                and self.app._device_integrations.accepts(ctx) and peer == self.peer and authority == self.authority)

    async def prepare(self, login, peer, authority_id, source):
        _identifier(peer)
        _identifier(authority_id)
        self.peer = peer
        runtime = self.app._device_integrations
        ctx = self.ctx
        bundle = runtime._require(ctx.scope)
        keys = bundle.integration.identity_provider
        trusted = await bundle.store.lookup(ctx.scope.account_id, peer)
        require(trusted is not None and trusted.state is TrustState.TRUSTED)
        if source:
            material = await keys.load_material(ctx.scope)
            pins = Fingerprints(*device_fingerprints(ctx.scope, material))
        else:
            pins = trusted.fingerprints
        self.authority = RecoveryAuthority(ctx.scope, authority_id, ctx.device_id if source else peer, pins)
        self.endpoint = await asyncio.to_thread(keys.recovery_endpoint, ctx, peer, self.authority, current=self.current)
        self.relay = RecoveryRelay(HttpClient(self.app._settings), login, self.endpoint)
        self.repo = RecoveryRepositoryAdapter(self.app._database, ctx.scope, transaction_guard=self.endpoint.check,
                                              archive=self.app._archives.repository(ctx))

    def verified(self, terms, ref):
        return not self.stopped.is_set() and self.terms == terms and self.ref == ref

    async def step(self, login, action, work, *, code="", peer="", backup="", review=None, confirmed=False):
        ctx = self.ctx
        if action == "enroll" and self.stage == "new":
            require(confirmed is True)
            self.backup = validate_backup_ref(backup)
            await self.prepare(login, peer, str(uuid4()), True)
            self.stage = "offer"
            return TransferReply(self.stage, ctx.device_id + "/" + self.authority.authority_id)
        if action == "request" and self.stage == "new":
            require(confirmed is True and type(peer) is str and len(peer) == 73 and peer[36] == "/")
            peer, authority = peer.split("/")
            await self.prepare(login, peer, authority, False)
            name = validate_backup_ref(backup)
            self.operation = await work.run(lambda: TransferTarget(self.endpoint, self.repo, name, current=self.verified))
            payload = {"version": 1, "authority": self.authority.authority_id, "source": peer,
                       "target": ctx.device_id, "request": str(self.operation.request.request_id), "backup": name}
            self.stage = "challenge"
            return TransferReply(self.stage, encode_base64(canonical_json_bytes(payload)))
        if action == "offer" and self.stage == "offer":
            raw = _decode(code)
            data = _load(raw)
            require(set(data) == {"version", "authority", "source", "target", "request", "backup"}
                    and canonical_json_bytes(data) == raw and type(data["version"]) is int and data["version"] == 1
                    and data["source"] == ctx.device_id and data["backup"] == validate_backup_ref(backup))
            _identifier(data["request"])
            require(data["target"] == self.peer and data["authority"] == self.authority.authority_id
                    and backup == self.backup)
            self.endpoint.check()
            now = utcnow()
            request = RecoveryRequest(UUID(data["request"]), UUID(ctx.scope.account_id), self.peer,
                                      RecoveryMode.CROSS_DEVICE, RecoveryRequestStatus.PENDING_AUTH, backup, now, now)
            keys = await self.app._backups._security.restore_keys(ctx)
            folder = sha256(ctx.scope.server_url.encode()).hexdigest()
            root = self.app._settings.data_dir / "backups" / folder / ctx.scope.account_id
            manager = RecoveryManager(self.repo, LocalFileBackupStorage(root), key_provider=keys)
            self.operation = await work.run(lambda: TransferSource(self.endpoint, request, manager))
            self.terms = self.operation.terms
            self.stage = "proof"
            return TransferReply(self.stage, encode_base64(self.terms.encode()), omitted=self.operation.omitted)
        if action == "review" and self.stage in ("challenge", "proof"):
            raw = _decode(code)
            if self.stage == "challenge":
                self.terms = RecoveryTerms.parse(raw)
            self.decision = await work.run(lambda: TransferDecision(self.operation, raw))
            self.stage = "confirm"
            return TransferReply(self.stage, review=self.decision.review)
        if action == "confirm" and self.stage == "confirm":
            require(confirmed is True)
            result = await work.run(lambda: self.decision.decide(review, confirmed=True))
            if self.endpoint.is_source:
                await self.relay.send(self.terms, result)
                self.stage = "sent"
                return TransferReply(self.stage)
            self.stage = "receive"
            return TransferReply(self.stage, encode_base64(result))
        if action == "receive" and self.stage == "receive":
            delivery = await self.relay.receive(self.terms)
            self.ref = digest(delivery.grant)
            await work.run(lambda: self.operation.accept(delivery))
            preview = await work.run(lambda: self.operation.restore(dry_run=True))
            self.stage = "restore"
            return TransferReply(self.stage, count=preview.result.inserted, omitted=self.operation.omitted)
        if action == "restore" and self.stage == "restore":
            require(confirmed is True)
            delivery = await self.relay.receive(self.terms)
            require(digest(delivery.grant) == self.ref)
            result = await work.run(self.operation.restore)
            self.stage = "done"
            return TransferReply(self.stage, count=result.result.inserted, omitted=self.operation.omitted)
        require(False)


class DesktopTransfer:
    def __init__(self, app):
        self.app = app
        self.session = None
        self.work = StorageWork()
        self.lock = asyncio.Lock()
        self.pending = set()

    async def _release(self, session):
        async with self.lock:
            await self.work.drain()
            if session.operation is not None and session.stage != "done":
                await self.work.run(session.operation.cancel)

    def retire(self, session):
        if session is self.session:
            self.invalidate()

    def _finished(self, task):
        self.pending.discard(task)
        if not task.cancelled():
            task.exception()

    async def close(self):
        self.invalidate()
        if self.pending:
            await asyncio.wait(tuple(self.pending))
        await self.work.close()

    def invalidate(self):
        session, self.session = self.session, None
        if session is not None:
            session.stop()
            task = asyncio.create_task(self._release(session))
            self.pending.add(task)
            task.add_done_callback(self._finished)

    async def perform(self, action, origin, dialog, **inputs):
        async def execute(login):
            async with self.lock:
                require(login.stamp == origin and self.app._device_integrations is not None)
                await self.work.drain()
                session = self.session
                if session is not None and (session.stopped.is_set() or not session.run.accepts(origin)):
                    self.invalidate()
                    session = None
                if action == "cancel" and session is None:
                    return TransferReply("cancelled")
                if session is None:
                    require(action in ("request", "enroll"))
                    self.app._safety.require("messaging")
                    session = self.session = _Session(self.app, login, dialog)
                require(session.dialog == dialog and session.ctx == origin)
                try:
                    if action == "finish" and session.stage == "sent":
                        self.invalidate()
                        return TransferReply("finished")
                    if action == "cancel":
                        session.cancelling = True
                        if session.terms is not None:
                            await session.relay.cancel(session.terms)
                        return TransferReply("cancelled")
                    result = await session.step(login, action, self.work, **inputs)
                    if session.timeout is None or action in ("offer", "review"):
                        if session.timeout is not None:
                            session.timeout.cancel()
                        deadline = session.terms.expires - time() if session.terms else 300
                        session.timeout = asyncio.get_running_loop().call_later(max(0, deadline), self.retire, session)
                    if result.stage == "done":
                        self.invalidate()
                    else:
                        session.endpoint.check()
                    return result
                except BaseException:
                    session.stop()
                    raise
                finally:
                    if action == "cancel" or session.stopped.is_set():
                        if self.session is session:
                            self.invalidate()

        return await self.app._auth.run(execute)
