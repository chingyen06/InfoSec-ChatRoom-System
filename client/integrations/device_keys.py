"""Login-owned unlock input for P3's public provider; no key format or KDF here."""

import asyncio
import threading
from dataclasses import dataclass, field
from pathlib import Path

from client.application.context import ApplicationContractError, ContextStamp
from client.device.secure import LockedKeys, SecureDeviceProvider


@dataclass(eq=False, repr=False)
class _Grant:
    context: ContextStamp
    secret: bytes = field(repr=False)
    token: object = field(default_factory=object, repr=False)


class DeviceKeyAccess:
    """One private local profile; use separate roots for separate local devices.

    Each provider callback captures one grant. A delayed worker cannot borrow a
    later login's secret. Pending P3 operations remain drainable after cancellation.
    The caller explicitly supplies this object; normal/demo startup is unchanged.
    """

    def __init__(self, root):
        self.root = Path(root)
        if not self.root.is_absolute() or ".." in self.root.parts:
            raise ApplicationContractError("Private device root must be absolute")
        self._lock = threading.Lock()
        self._grant = None
        self._pending = set()

    def unlock(self, context, secret):
        if type(context) is not ContextStamp or type(secret) is not bytes or not 1 <= len(secret) <= 1024:
            raise ApplicationContractError("Dedicated unlock input is required")
        grant = _Grant(context, secret)
        with self._lock:
            if self._grant is not None:
                self._grant.secret = b""
            self._grant = grant
        return grant

    def clear(self, grant=None):
        with self._lock:
            if grant is None or self._grant is grant:
                if self._grant is not None:
                    self._grant.secret = b""
                self._grant = None

    def is_unlocked(self, context):
        with self._lock:
            grant = self._grant
            return (grant is not None and (grant.context.scope, grant.context.login_id) ==
                    (context.scope, context.login_id))

    def _source(self, scope, *, context=None):
        with self._lock:
            grant = self._grant
            if context is not None and (grant is None or (grant.context.scope, grant.context.login_id) !=
                                       (context.scope, context.login_id)):
                grant = None

        def unlock(requested):
            with self._lock:
                if grant is not None and self._grant is grant and requested == scope == grant.context.scope:
                    return grant.secret
            return None

        return unlock

    def _provider(self, scope):
        return SecureDeviceProvider(self.root, self._source(scope))

    def token_for(self, context):
        """Opaque grant identity; never pass it or its owner to a UI DTO."""
        with self._lock:
            grant = self._grant
            if grant is not None and (grant.context.scope, grant.context.login_id) == (context.scope, context.login_id):
                return grant.token
        return None

    def unlock_source_for(self, context):
        """Thread-safe P3 callback bound to this particular login/unlock grant."""
        if not self.is_unlocked(context):
            raise LockedKeys("Device is locked")
        return self._source(context.scope, context=context)

    def provider_for(self, context):
        """P3 provider bound to this unlock grant, for later DeviceIntegration composition."""
        return SecureDeviceProvider(self.root, self.unlock_source_for(context))

    def _finished(self, task):
        self._pending.discard(task)
        if not task.cancelled():
            task.exception()

    async def _invoke(self, operation):
        task = asyncio.create_task(operation)
        self._pending.add(task)
        task.add_done_callback(self._finished)
        return await asyncio.shield(task)

    async def drain(self):
        while self._pending:
            await asyncio.wait(tuple(self._pending))

    async def prepare(self):
        # P3 still performs all path/ownership/permission validation.
        await self._invoke(asyncio.to_thread(self.root.mkdir, mode=0o700, parents=True, exist_ok=True))

    async def load_identity(self, scope):
        return await self._invoke(self._provider(scope).load_identity(scope))

    async def load_material(self, scope):
        return await self._invoke(self._provider(scope).load_material(scope))

    async def bind_device(self, material, device_id):
        return await self._invoke(self._provider(material.scope).bind_device(material, device_id))

    async def provision(self, scope, name):
        return await self._invoke(self._provider(scope).provision(scope, name))
