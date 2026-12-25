"""Login-scoped bridge to the synchronous recovery key contract.

Supply the same DeviceKeyAccess used by the login and a thread-safe local
authorization check. Use backup_keys for creation and restore_keys only for
preview/restore. The v1 recovery interface cannot express intent in a key ID.
"""

import asyncio
import hashlib
from threading import Event
from uuid import UUID

from client.application.context import ContextStamp
from client.device.backup_keys import KeyFailure, KeyPurpose, KeyState, KeyUse, RecoveryKeyError
from client.device.backup_store import BackupKeyStore
from client.protocol.canonical import canonical_json_bytes
from client.recovery.errors import BackupKeyError


def snapshot_scope(scope, device_id):
    fields = {"server": scope.server_url, "account": scope.account_id,
              "device": device_id, "purpose": KeyPurpose.BACKUP.value}
    return hashlib.sha256(b"InfoSec-ChatRoom/P4/BackupScope/v2\x00" + canonical_json_bytes(fields)).hexdigest()


class _ScopedKeys:
    """Worker-only provider. No key bytes survive between calls."""

    def __init__(self, store, context, use):
        self._store = store
        self._context = context
        self._owner = UUID(context.scope.account_id)
        self._use = use

    def check_current(self):
        try:
            self._store.check_current()
        except RecoveryKeyError:
            raise BackupKeyError("Backup key unavailable") from None

    def backup_scope(self, account, *, restore):
        self._require_owner(account.account_id)
        if account.device_id != self._context.device_id or restore is not (self._use is KeyUse.DECRYPT):
            raise BackupKeyError("Backup key unavailable")
        self.check_current()
        return snapshot_scope(self._context.scope, account.device_id)

    def _require_owner(self, owner):
        if type(owner) is not UUID or owner != self._owner:
            raise BackupKeyError("Backup key unavailable")

    def get_active_key_id(self, owner_id: UUID) -> str:
        self._require_owner(owner_id)
        if self._use is not KeyUse.ENCRYPT:
            raise BackupKeyError("Backup key unavailable")
        try:
            return self._store.active_id()
        except RecoveryKeyError:
            raise BackupKeyError("Backup key unavailable") from None

    def get_backup_key(self, owner_id: UUID, key_id: str) -> bytes:
        self._require_owner(owner_id)
        try:
            return self._store._key_for(key_id, self._use)
        except RecoveryKeyError:
            raise BackupKeyError("Backup key unavailable") from None


class DeviceBackupSecurityProvider:
    """Require a current, locally authorized device on every worker access.

    authorized(context) must check login validity and local revocation policy.
    It must not call Tk or re-enter the device vault.
    """

    def __init__(self, access, *, authorized):
        self._access = access
        self._authorized = authorized

    async def _run(self, context, operation):
        if type(context) is not ContextStamp or context.device_id is None:
            raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)
        cancelled = Event()
        try:
            token = self._access.token_for(context)
            if token is None:
                raise RecoveryKeyError(KeyFailure.LOCKED)
            unlock = self._access.unlock_source_for(context)

            def current():
                return (not cancelled.is_set() and self._access.token_for(context) is token
                        and self._authorized(context) is True)

            store = BackupKeyStore(self._access.root, context, unlock, authorized=current)
            result = await asyncio.to_thread(operation, store)
            if not current():
                raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)
            return result
        except asyncio.CancelledError:
            cancelled.set()
            raise
        except RecoveryKeyError:
            raise
        except Exception:
            raise RecoveryKeyError(KeyFailure.UNAUTHORIZED) from None

    async def provision(self, context: ContextStamp) -> str:
        return await self._run(context, BackupKeyStore.create)

    async def rotate(self, context: ContextStamp, active_id: str) -> str:
        return await self._run(context, lambda store: store.rotate(active_id))

    async def retire(self, context: ContextStamp, key_id: str, state: KeyState) -> None:
        await self._run(context, lambda store: store.retire(key_id, state))

    async def _provider(self, context, use):
        def load(store):
            store.pin()
            if use is KeyUse.ENCRYPT:
                store.active_id()
            else:
                store.require_readable()
            return _ScopedKeys(store, context, use)

        try:
            return await self._run(context, load)
        except RecoveryKeyError:
            return None

    async def backup_keys(self, context: ContextStamp) -> _ScopedKeys | None:
        return await self._provider(context, KeyUse.ENCRYPT)

    async def restore_keys(self, context: ContextStamp) -> _ScopedKeys | None:
        return await self._provider(context, KeyUse.DECRYPT)
