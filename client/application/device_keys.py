"""Explicit device-key operations using P3; UI results contain metadata only."""

import asyncio
import threading
from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import StrEnum

from client.application.auth import AuthenticationRequired, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial
from client.application.storage_work import StorageWork
from client.device.identity import DeviceError
from client.device.secure import CorruptKeys, LockedKeys, MissingKeys, RevokedKeys
from client.storage.device_keys import DeviceKeyRepository
from client.storage.migrations import LocalDatabaseError


class DeviceKeyStatus(StrEnum):
    NOT_CONFIGURED = "not_configured"
    LOCKED = "locked"
    MISSING = "missing"
    UNBOUND = "unbound"
    UNLOCKED = "unlocked"
    CREATED = "created"
    REVOKED = "revoked"
    CORRUPT = "corrupt"
    UNLOCK_FAILED = "unlock_failed"
    REPLACEMENT_BLOCKED = "replacement_blocked"
    STORAGE_FAILED = "storage_failed"
    FAILED = "failed"
    DEVICE_UNAVAILABLE = "device_unavailable"


@dataclass(frozen=True, slots=True, repr=False)
class DeviceKeyView:
    status: DeviceKeyStatus
    device_id: str | None = None
    name: str | None = None
    local_status: str | None = None
    can_create: bool = False
    unlocked: bool = False


class DeviceKeyService:
    def __init__(self, auth, database, access=None, *, revocation_policy=None):
        self._auth, self._database, self._access = auth, database, access
        self._serial, self._storage = asyncio.Lock(), StorageWork()
        self._last = None
        self._revocation_policy = revocation_policy
        self._unsubscribe = auth.subscribe_invalidation(self._invalidated)

    @property
    def configured(self):
        return self._access is not None

    @property
    def current_view(self):
        session, previous = self._auth.current_session, self._last
        if session is None or previous is None or previous[:2] != (session.context.scope, session.context.login_id):
            return None
        view = previous[2]
        if view.unlocked and not self._access.is_unlocked(session.context.stamp):
            from dataclasses import replace
            return replace(view, status=DeviceKeyStatus.LOCKED, unlocked=False, can_create=False)
        return view

    def initialized(self, context):
        previous = self.current_view
        if previous is not None and self._access.is_unlocked(context):
            from dataclasses import replace
            self._last = (context.scope, context.login_id, replace(previous, status=DeviceKeyStatus.UNLOCKED,
                device_id=context.device_id, local_status="active", unlocked=True, can_create=False))

    def clear_unlock(self, context):
        if self._access is not None and self._access.is_unlocked(context):
            self._access.clear()
            self._last = None

    def _invalidated(self):
        session = self._auth.current_session
        if self._access is not None and (session is None or not self._access.is_unlocked(session.context.stamp)):
            self._access.clear()
            self._last = None

    async def drain(self):
        await self._storage.drain()
        if self._access is not None:
            await self._access.drain()

    async def close(self):
        self._unsubscribe()
        if self._access is not None:
            self._access.clear()
        await self.drain()
        await self._storage.close()

    @asynccontextmanager
    async def initialization(self):
        async with self._serial:
            await self.drain()
            yield

    async def view(self, *, origin=None):
        return await self._run("view", origin=origin)

    async def unlock(self, secret, *, origin=None):
        return await self._run("unlock", secret=secret, origin=origin)

    async def create(self, name, secret, *, origin=None):
        if (type(name) is not str or not 1 <= len(name.strip()) <= 64
                or any(ord(char) < 32 or ord(char) == 127 for char in name)):
            raise ApplicationContractError("Device name is invalid")
        return await self._run("create", name=name.strip(), secret=secret, origin=origin)

    async def lock(self, *, origin=None):
        return await self._run("lock", origin=origin)

    async def _run(self, action, *, name=None, secret=None, origin=None):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        requested = session.context.stamp
        if origin is not None and requested != origin:
            raise StaleOperationError()
        cancelled = threading.Event()

        async def operation(context):
            grant = None

            def guard():
                if cancelled.is_set() or not self._auth.accepts(context.stamp):
                    raise StaleOperationError()

            async with self._serial:
                await self.drain()
                guard()
                if self._access is None:
                    return DeviceKeyView(DeviceKeyStatus.NOT_CONFIGURED)
                repository = DeviceKeyRepository(self._database, context.scope)
                record = await self._storage.run(repository.read)
                guard()

                def result(status, identity=None, material=None):
                    guard()
                    value = DeviceKeyView(status, identity.device_id if identity else record.device_id,
                        material.name if material else record.name, record.status,
                        status is DeviceKeyStatus.MISSING and not record.creation_started and record.device_id is None,
                        self._access.is_unlocked(context.stamp))
                    self._last = (context.scope, context.login_id, value)
                    return value

                try:
                    if self._revocation_policy is not None:
                        decisions = await self._revocation_policy.refresh(context.scope)
                        guard()
                        if decisions["locals"]:
                            self._access.clear()
                            return result(DeviceKeyStatus.REVOKED)
                    if action == "lock":
                        self._access.clear()
                        return result(DeviceKeyStatus.LOCKED)
                    remote_unavailable = record.status == "revoked" and self._revocation_policy is not None
                    if record.status == "revoked" and not remote_unavailable:
                        self._access.clear()
                        return result(DeviceKeyStatus.REVOKED)
                    if action in ("create", "unlock"):
                        if action == "create" and (record.creation_started or record.device_id is not None):
                            return result(DeviceKeyStatus.REPLACEMENT_BLOCKED)
                        self._access.clear()
                        self._last = None
                        await self._access.prepare()
                        guard()
                        grant = self._access.unlock(context.stamp, secret)
                    elif not self._access.is_unlocked(context.stamp):
                        if remote_unavailable:
                            return result(DeviceKeyStatus.DEVICE_UNAVAILABLE)
                        previous = self._last
                        if previous is not None and previous[:2] == (context.scope, context.login_id) and not previous[2].unlocked:
                            return previous[2]
                        return result(DeviceKeyStatus.LOCKED)
                    identity = await self._access.load_identity(context.scope)
                    material = await self._access.load_material(context.scope)
                    guard()
                    if material is None:
                        if identity is not None or record.creation_started or record.device_id is not None:
                            self._access.clear(grant)
                            return result(DeviceKeyStatus.REPLACEMENT_BLOCKED)
                        if action == "create":
                            marked = await self._storage.run(lambda: repository.begin_creation(session.user.username, guard))
                            guard()
                            if not marked:
                                return result(DeviceKeyStatus.REPLACEMENT_BLOCKED)
                            material = await self._access.provision(context.scope, name)
                            guard()
                            return result(DeviceKeyStatus.CREATED, material=material)
                        return result(DeviceKeyStatus.MISSING)
                    if type(material) is not DeviceKeyMaterial or material.scope != context.scope:
                        raise DeviceError("Invalid device material")
                    if identity is not None and (type(identity) is not DeviceIdentity or identity.scope != context.scope
                            or record.device_id is not None and identity.device_id != record.device_id
                            or (identity.x25519_key_ref, identity.ed25519_key_ref) !=
                               (material.x25519_key_ref, material.ed25519_key_ref)):
                        raise DeviceError("Invalid local binding")
                    return result(DeviceKeyStatus.DEVICE_UNAVAILABLE if remote_unavailable else
                                  DeviceKeyStatus.UNLOCKED if identity else DeviceKeyStatus.UNBOUND, identity, material)
                except (asyncio.CancelledError, StaleOperationError):
                    if grant is not None:
                        self._access.clear(grant)
                    raise
                except (LockedKeys, MissingKeys, CorruptKeys, RevokedKeys, DeviceError, LocalDatabaseError) as error:
                    self._access.clear()
                    status = next((status for category, status in (
                        (RevokedKeys, DeviceKeyStatus.REVOKED), (CorruptKeys, DeviceKeyStatus.CORRUPT),
                        (MissingKeys, DeviceKeyStatus.REPLACEMENT_BLOCKED), (LockedKeys, DeviceKeyStatus.UNLOCK_FAILED),
                        (LocalDatabaseError, DeviceKeyStatus.STORAGE_FAILED)) if isinstance(error, category)), DeviceKeyStatus.FAILED)
                    return result(status)
                except BaseException:
                    if grant is not None:
                        self._access.clear(grant)
                    raise

        try:
            return await self._auth.run(operation)
        finally:
            cancelled.set()
