"""Explicit archive access for one login. Capture failures never retry live crypto."""

import asyncio
from dataclasses import dataclass
from time import time

from client.application.auth import StaleOperationError
from client.application.messaging_events import PlaintextReceived
from client.application.storage_work import StorageWork
from client.device import archive
from client.device.archive_keys import ArchiveError, RETENTION, open_archive
from client.domain.messages import MessageEnvelope
from client.integrations.outbox_frames import parse_outgoing
from client.protocol.canonical import strict_json_loads
from client.storage.archives import ArchiveRepository, maintain_archives
from client.storage.devices import DeviceRepository


@dataclass(frozen=True, slots=True, repr=False)
class ArchiveTicket:
    repository: ArchiveRepository
    sealed: bytes


class ArchiveService:
    def __init__(self, auth, access, database, policy):
        self._auth, self._access, self._database, self._policy = auth, access, database, policy
        self._storage = StorageWork()
        self._serial = asyncio.Lock()
        self._repo = self._sweeper = None
        self._epoch = 0
        self.failed = False
        self._unsubscribe = auth.subscribe_invalidation(self.lock)

    def lock(self):
        self._epoch += 1
        if self._repo is not None:
            self._repo.grant.close()
            self._repo = None
        self.failed = False

    async def close(self):
        self.lock()
        self._unsubscribe()
        if self._sweeper is not None:
            self._sweeper.cancel()
            await asyncio.gather(self._sweeper, return_exceptions=True)
        await self._storage.close()

    async def cleanup(self):
        try:
            await self._storage.run(lambda: maintain_archives(self._database, None))
        except Exception:
            self.failed = True
        if self._sweeper is None:
            self._sweeper = asyncio.create_task(self._sweep())

    async def _sweep(self):
        while True:
            await asyncio.sleep(60)
            await self.cleanup()

    def status(self, context):
        repo = self.repository(context)
        if repo is None:
            return "locked"
        try:
            repo.grant.check()
        except ArchiveError:
            self.lock()
            return "locked"
        if self.failed:
            return "failed"
        return "enabled" if repo.grant.capture else "read_only"

    def repository(self, context):
        repo = self._repo
        if repo is not None and repo.grant.context == context:
            return repo
        return None

    async def change(self, context, action, secret):
        async with self._serial:
            if not self._auth.accepts(context):
                raise StaleOperationError()
            self.lock()
            if action == "lock":
                return "locked"
            epoch = self._epoch
            token = self._access.token_for(context)

            def current():
                return (self._epoch == epoch and self._auth.accepts(context)
                        and self._access.token_for(context) is token and self._policy.allowed(context))

            def work():
                if DeviceRepository(self._database, context.scope).get_status(context.device_id) != "active":
                    raise ArchiveError("Device unavailable")
                grant = open_archive(self._access, context, secret, action, current)
                maintain_archives(self._database, context, initialize=grant is not None, revoke=action == "revoke")
                return grant

            try:
                grant = await self._storage.run(work)
                if not current():
                    raise StaleOperationError()
                if grant is None:
                    return "revoked"
                self._repo = ArchiveRepository(self._database, grant, self._policy.allowed)
                return "enabled" if grant.capture else "read_only"
            except asyncio.CancelledError:
                self.lock()
                raise
            except StaleOperationError:
                raise
            except Exception:
                self.lock()
                return "unavailable"

    def _capture(self, context):
        repo = self.repository(context)
        return repo if repo is not None and repo.grant.capture else None

    def prepared(self, local_id, prepared, plaintext):
        repo = self._capture(prepared.context)
        if repo is None:
            return None
        try:
            ctx = prepared.context
            frame = parse_outgoing(ctx.scope, ctx.device_id, prepared.raw_frame)
            return ArchiveTicket(repo, archive._prepared(repo.grant, local_id, frame, plaintext))
        except Exception:
            self.failed = True

    def received(self, context, message, event):
        repo = self._capture(context)
        if repo is None:
            return None
        try:
            if (type(event) is not PlaintextReceived or event.context != context
                    or event.unsigned_server_id != message.id
                    or MessageEnvelope.from_message_out(strict_json_loads(event.raw_frame)["data"]) != message):
                raise ArchiveError("Missing authenticated event")
            return ArchiveTicket(repo, archive._received(repo.grant, message, event.plaintext))
        except Exception:
            self.failed = True

    async def commit(self, ticket, message=None, *, local_id=None, echo=None):
        if type(ticket) is not ArchiveTicket or ticket.repository is not self._repo:
            return
        repo, blob = ticket.repository, ticket.sealed
        try:
            if echo is not None:
                message = MessageEnvelope.from_message_out(strict_json_loads(echo)["data"])
                blob = archive._confirmed(repo.grant, local_id, message, blob)
            await self._storage.run(lambda: repo.save(message, blob))
        except Exception:
            if repo is self._repo:
                self.failed = True

    async def read(self, context, identifier):
        repo = self.repository(context)
        if repo is None:
            return None
        try:
            result = await self._storage.run(lambda: repo.read(identifier))
            if result is None or repo is not self._repo:
                return None
            kind, captured, plaintext, message = result
            repo.check_peer(message, kind)
            if captured + RETENTION > time():
                return kind, plaintext, captured + RETENTION
        except Exception:
            return None
