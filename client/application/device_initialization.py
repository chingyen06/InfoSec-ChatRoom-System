"""Coordinate provided identity, existing device APIs, references and login binding.

No keys are generated, reconstructed, serialized privately, or fetched from a
personal filesystem here. A bound-but-missing/revoked device is never replaced.
POST outcomes that are unknown/conflicting are reconciled by GET on a later
attempt; a single initialization never repeats the registration POST.
"""

import asyncio
from dataclasses import dataclass
from enum import StrEnum

from client.application.auth import AuthenticatedResult, AuthenticationRequired, AuthService, StaleOperationError
from client.application.directory import DirectoryService, parse_own_device
from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial, DeviceProvisioningProvider
from client.storage.database import LocalDatabase
from client.storage.devices import DeviceRepository
from client.storage.messages import MessageRepository
from client.storage.migrations import LocalDatabaseError
from client.transport.http_client import HttpResponseError, HttpTransportError


class DeviceInitStatus(StrEnum):
    NOT_CONFIGURED = "not_configured"
    IDENTITY_MISSING = "identity_missing"
    KEYS_UNAVAILABLE = "keys_unavailable"
    DEVICE_NOT_FOUND = "device_not_found"
    REVOKED = "revoked"
    KEY_MISMATCH = "key_mismatch"
    REGISTRATION_UNKNOWN = "registration_unknown"
    REGISTRATION_CONFLICT = "registration_conflict"
    PROVIDER_FAILED = "provider_failed"
    STORAGE_FAILED = "storage_failed"
    READY = "ready"
    DEVICE_UNAVAILABLE = "device_unavailable"


@dataclass(frozen=True, slots=True, repr=False)
class DeviceInitialization:
    status: DeviceInitStatus
    device_id: str | None = None
    name: str | None = None


class DeviceInitializationService:
    def __init__(self, auth: AuthService, database: LocalDatabase, provider: DeviceProvisioningProvider | None = None, *, remote_status_is_hint=False):
        self._auth, self._database, self._provider = auth, database, provider
        self._directory = DirectoryService(auth, database)
        self._lock = asyncio.Lock()
        self._last = None
        self._remote_status_is_hint = remote_status_is_hint

    @property
    def current_result(self):
        return self._last if self._last is not None and self._auth.accepts(self._last.context) else None

    def _check(self, origin):
        if not self._auth.accepts(origin):
            raise StaleOperationError()

    async def _read(self, origin):
        self._check(origin)
        result = await self._directory.list_own_devices()
        self._check(origin)
        return result.value

    async def _provider_call(self, origin, operation):
        self._check(origin)
        result = await self._auth.run(lambda context: operation())
        self._check(origin)
        return result.value

    async def _storage(self, origin, operation):
        self._check(origin)
        result = await self._auth.run(lambda context: asyncio.to_thread(operation))
        self._check(origin)
        return result.value

    async def _finish(self, origin, status, device_id=None, name=None):
        self._check(origin)
        if status == DeviceInitStatus.REVOKED and self._remote_status_is_hint:
            status = DeviceInitStatus.DEVICE_UNAVAILABLE
        if status != DeviceInitStatus.READY:
            try:
                await self._storage(origin, lambda: DeviceRepository(self._database, origin.scope).clear_current(
                    device_id, status="revoked" if status == DeviceInitStatus.REVOKED else "missing_keys",
                ))
            except LocalDatabaseError:
                status = DeviceInitStatus.STORAGE_FAILED
        self._check(origin)
        result = AuthenticatedResult(origin, DeviceInitialization(status, device_id, name))
        self._last = result
        return result

    @staticmethod
    def _matches(candidate, material):
        return (candidate.x25519_public_key, candidate.ed25519_public_key) == (
            material.x25519_public_key, material.ed25519_public_key,
        )

    async def initialize(self):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        requested = session.context.stamp
        async with self._lock:
            self._check(requested)
            origin = self._auth.bind_device(requested, None)
            self._last = None
            if self._provider is None:
                return await self._finish(origin, DeviceInitStatus.NOT_CONFIGURED)
            try:
                identity = await self._provider_call(origin, lambda: self._provider.load_identity(origin.scope))
                material = await self._provider_call(origin, lambda: self._provider.load_material(origin.scope))
            except (StaleOperationError, AuthenticationRequired):
                raise
            except Exception:
                return await self._finish(origin, DeviceInitStatus.PROVIDER_FAILED)
            if identity is not None and (type(identity) is not DeviceIdentity or identity.scope != origin.scope):
                return await self._finish(origin, DeviceInitStatus.PROVIDER_FAILED)
            if material is None:
                status = DeviceInitStatus.KEYS_UNAVAILABLE if identity is not None else DeviceInitStatus.IDENTITY_MISSING
                return await self._finish(origin, status, identity.device_id if identity else None)
            if type(material) is not DeviceKeyMaterial or material.scope != origin.scope:
                return await self._finish(origin, DeviceInitStatus.PROVIDER_FAILED)
            if identity is not None and (identity.x25519_key_ref, identity.ed25519_key_ref) != (material.x25519_key_ref, material.ed25519_key_ref):
                return await self._finish(origin, DeviceInitStatus.KEY_MISMATCH, identity.device_id)
            if identity is not None:
                try:
                    local_status = await self._storage(origin, lambda: DeviceRepository(self._database, origin.scope).get_status(identity.device_id))
                except LocalDatabaseError:
                    return await self._finish(origin, DeviceInitStatus.STORAGE_FAILED, identity.device_id)
                if local_status == "revoked" and not self._remote_status_is_hint:
                    return await self._finish(origin, DeviceInitStatus.REVOKED, identity.device_id)
            devices = await self._read(origin)
            if identity is not None:
                candidate = next((item for item in devices if item.device_id == identity.device_id), None)
                if candidate is None:
                    return await self._finish(origin, DeviceInitStatus.DEVICE_NOT_FOUND, identity.device_id)
            else:
                candidate = next((item for item in devices if self._matches(item, material)), None)
                if candidate is None and any(item.ed25519_public_key == material.ed25519_public_key for item in devices):
                    return await self._finish(origin, DeviceInitStatus.KEY_MISMATCH)
                if candidate is None:
                    try:
                        response = await self._auth.request("POST", "/devices", json_body={
                            "name": material.name, "x25519_public_key": material.x25519_public_key,
                            "ed25519_public_key": material.ed25519_public_key,
                        })
                        self._check(origin)
                        candidate = parse_own_device(response.value, origin.scope.account_id)
                    except HttpTransportError:
                        return await self._finish(origin, DeviceInitStatus.REGISTRATION_UNKNOWN)
                    except HttpResponseError as error:
                        if error.status_code != 409:
                            raise
                        devices = await self._read(origin)
                        candidate = next((item for item in devices if self._matches(item, material)), None)
                        if candidate is None:
                            return await self._finish(origin, DeviceInitStatus.REGISTRATION_CONFLICT)
            if candidate.availability.value == "revoked":
                return await self._finish(origin, DeviceInitStatus.REVOKED, candidate.device_id, candidate.name)
            if not self._matches(candidate, material):
                return await self._finish(origin, DeviceInitStatus.KEY_MISMATCH, candidate.device_id, candidate.name)
            try:
                local_status = await self._storage(origin, lambda: DeviceRepository(self._database, origin.scope).get_status(candidate.device_id))
            except LocalDatabaseError:
                return await self._finish(origin, DeviceInitStatus.STORAGE_FAILED, candidate.device_id)
            if local_status == "revoked":
                return await self._finish(origin, DeviceInitStatus.REVOKED, candidate.device_id, candidate.name)
            if identity is None:
                try:
                    identity = await self._provider_call(origin, lambda: self._provider.bind_device(material, candidate.device_id))
                except (StaleOperationError, AuthenticationRequired):
                    raise
                except Exception:
                    return await self._finish(origin, DeviceInitStatus.PROVIDER_FAILED, candidate.device_id)
                if (type(identity) is not DeviceIdentity or identity.scope != origin.scope or identity.device_id != candidate.device_id
                        or (identity.x25519_key_ref, identity.ed25519_key_ref) != (material.x25519_key_ref, material.ed25519_key_ref)):
                    return await self._finish(origin, DeviceInitStatus.PROVIDER_FAILED, candidate.device_id)

            def store():
                MessageRepository(self._database, origin.scope).save_account(session.user.username)
                DeviceRepository(self._database, origin.scope).save_current(
                    candidate.device_id, candidate.name, material.x25519_public_key, material.ed25519_public_key,
                    identity.x25519_key_ref, identity.ed25519_key_ref,
                )

            try:
                await self._storage(origin, store)
            except LocalDatabaseError:
                return await self._finish(origin, DeviceInitStatus.STORAGE_FAILED, candidate.device_id)
            bound = self._auth.bind_device(origin, candidate.device_id)
            return await self._finish(bound, DeviceInitStatus.READY, candidate.device_id, candidate.name)
