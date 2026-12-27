"""Credential-free capabilities derived from current application owners."""

from dataclasses import dataclass
from enum import StrEnum

from client.application.auth import AuthenticationRequired, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.device_initialization import DeviceInitStatus
from client.application.device_keys import DeviceKeyStatus
from client.application.lifecycle import LifecycleStatus
from client.device.identity import DeviceError
from client.storage.migrations import LocalDatabaseError


class SafetyState(StrEnum):
    LOCKED = "locked"
    NOT_CREATED = "not_created"
    MISSING = "missing"
    CORRUPT = "corrupt"
    UNLOCK_FAILED = "unlock_failed"
    NOT_INITIALIZED = "not_initialized"
    REVOKED = "revoked"
    REVOCATION_PENDING = "revocation_pending"
    DEVICE_UNAVAILABLE = "device_unavailable"
    IDENTITY_MISMATCH = "identity_mismatch"
    AUTH_FAILED = "auth_failed"
    AUTH_TIMEOUT = "auth_timeout"
    CLOSE_FAILED = "close_failed"
    STORAGE_FAILED = "storage_failed"
    READY = "ready"
    STARTING = "starting"
    CONNECTED = "connected"


class SafetyBlocked(ApplicationContractError):
    def __init__(self, state):
        self.state = state
        super().__init__("Current application security state prohibits this operation")


@dataclass(frozen=True, slots=True, repr=False)
class SafetyView:
    state: SafetyState
    revision: int
    runtime_id: str | None
    key_status: str | None
    can_initialize: bool = False
    can_connect: bool = False
    can_stop: bool = False
    can_manage_keys: bool = True
    can_backup: bool = False
    can_manage_backup_key: bool = False


class SafetyService:
    """Polling reads metadata only; explicit probes and connect validate the SDK."""

    def __init__(self, auth, keys, devices, runtime, lifecycle, backups, halt):
        self.auth, self.keys, self.devices = auth, keys, devices
        self.runtime, self.lifecycle, self.backups, self.halt = runtime, lifecycle, backups, halt
        self.revision, self._failure = 0, None
        self._login, self._remote_hint = None, False
        self._unsubscribe = auth.subscribe_invalidation(self.invalidate)

    def invalidate(self):
        session = self.auth.current_session
        login = (session.context.scope, session.context.login_id) if session else None
        if login != self._login:
            self._remote_hint = False
        self._login = login
        self.revision += 1
        self._failure = None

    def close(self):
        self._unsubscribe()

    def initialized(self):
        self._remote_hint = False
        self._failure = None
        self.revision += 1

    def view(self):
        session = self.auth.current_session
        if session is None:
            raise AuthenticationRequired()
        context, life = session.context.stamp, self.lifecycle.view
        keys = self.keys.current_view
        status = keys.status if keys else DeviceKeyStatus.LOCKED
        unlocked = keys is not None and keys.unlocked
        data = self.runtime.policy._states.get(context.scope, {})
        decisions = data.get("locals", {})
        if life.status is LifecycleStatus.DEVICE_AUTHENTICATION_FAILED:
            self._failure = SafetyState.AUTH_FAILED
        elif life.status is LifecycleStatus.DEVICE_AUTHENTICATION_TIMEOUT:
            self._failure = SafetyState.AUTH_TIMEOUT
        if (life.status is LifecycleStatus.DEVICE_UNAVAILABLE or status is DeviceKeyStatus.DEVICE_UNAVAILABLE
                or self.devices.current_result is not None and self.devices.current_result.value.status is DeviceInitStatus.DEVICE_UNAVAILABLE):
            self._remote_hint = True
        if self.runtime.cleanup_failed or life.status is LifecycleStatus.CLOSE_FAILED:
            state = SafetyState.CLOSE_FAILED
        elif decisions:
            state = SafetyState.REVOKED if all(item["keys"] for item in decisions.values()) else SafetyState.REVOCATION_PENDING
        elif status is DeviceKeyStatus.REVOKED:
            state = SafetyState.REVOKED
        elif status is DeviceKeyStatus.REPLACEMENT_BLOCKED:
            state = SafetyState.MISSING
        elif status is DeviceKeyStatus.CORRUPT:
            state = SafetyState.CORRUPT
        elif status is DeviceKeyStatus.UNLOCK_FAILED:
            state = SafetyState.UNLOCK_FAILED
        elif status in (DeviceKeyStatus.STORAGE_FAILED, DeviceKeyStatus.FAILED):
            state = SafetyState.STORAGE_FAILED
        elif self._failure is not None:
            state = self._failure
        elif life.status is LifecycleStatus.DEVICE_AUTHENTICATION_FAILED:
            state = SafetyState.AUTH_FAILED
        elif life.status is LifecycleStatus.DEVICE_AUTHENTICATION_TIMEOUT:
            state = SafetyState.AUTH_TIMEOUT
        elif self._remote_hint:
            state = SafetyState.DEVICE_UNAVAILABLE
        elif self.devices.current_result is not None and self.devices.current_result.value.status is DeviceInitStatus.KEY_MISMATCH:
            state = SafetyState.IDENTITY_MISMATCH
        elif not unlocked:
            state = SafetyState.NOT_CREATED if status is DeviceKeyStatus.MISSING else SafetyState.LOCKED
        elif context.device_id is None:
            state = SafetyState.NOT_INITIALIZED
        elif life.status is LifecycleStatus.CONNECTED:
            state = SafetyState.CONNECTED
        elif life.status is LifecycleStatus.STARTING:
            state = SafetyState.STARTING
        else:
            state = SafetyState.READY
        usable = state in (SafetyState.READY, SafetyState.CONNECTED, SafetyState.STARTING)
        initialize = unlocked and state in (SafetyState.NOT_INITIALIZED, SafetyState.READY,
                                            SafetyState.DEVICE_UNAVAILABLE, SafetyState.IDENTITY_MISMATCH)
        return SafetyView(state, self.revision, life.runtime_id, status.value if status else None,
            can_initialize=initialize, can_connect=state is SafetyState.READY,
            can_stop=life.runtime_id is not None or state is SafetyState.CLOSE_FAILED,
            can_manage_backup_key=usable and context.device_id is not None,
            can_backup=usable and context.device_id is not None and self.backups.configured)

    async def refresh(self, *, acknowledge=False, origin=None):
        session = self.auth.current_session
        if session is None:
            raise AuthenticationRequired()
        context, revision = session.context.stamp, self.revision
        if origin is not None and origin != context:
            raise StaleOperationError()
        if self.view().state is SafetyState.CLOSE_FAILED:
            return self.view()
        try:
            await self.keys.view(origin=context)
        except (StaleOperationError, AuthenticationRequired):
            raise
        except (LocalDatabaseError, DeviceError):
            if not self.auth.accepts(context) or revision != self.revision:
                raise StaleOperationError()
            self._failure = SafetyState.STORAGE_FAILED
        if not self.auth.accepts(context) or revision != self.revision:
            raise StaleOperationError()
        current = self.view()
        if current.state not in (SafetyState.READY, SafetyState.CONNECTED, SafetyState.STARTING,
                                 SafetyState.AUTH_FAILED, SafetyState.AUTH_TIMEOUT):
            await self.halt()
        if not self.auth.accepts(context) or revision != self.revision:
            raise StaleOperationError()
        if acknowledge and self.keys.current_view is not None and self.keys.current_view.unlocked:
            self.lifecycle.acknowledge_start_failure()
            self._failure = None if self.keys.current_view.status not in (
                DeviceKeyStatus.STORAGE_FAILED, DeviceKeyStatus.FAILED) else self._failure
        self.revision += 1
        return self.view()

    def require(self, action):
        current = self.view()
        allowed = {"initialize": current.can_initialize, "connect": current.can_connect,
                   "backup_key": current.can_manage_backup_key,
                   "messaging": current.state is SafetyState.CONNECTED, "backup": current.can_backup}.get(action, False)
        if not allowed:
            raise SafetyBlocked(current.state)
        return current
