"""Same-device P4 orchestration with scoped storage and guarded worker lifetime."""

import asyncio
import hashlib
import threading
import uuid
from dataclasses import dataclass, replace
from enum import StrEnum

from client.application.auth import StaleOperationError
from client.application.storage_work import StorageWork
from client.integrations.recovery_repository import RecoveryRepositoryAdapter
from client.recovery.adapters.local_storage import LocalFileBackupStorage, validate_backup_ref
from client.recovery.backup import BackupManager
from client.recovery.interfaces import backup_scope
from client.recovery.errors import (
    AccountScopeError, BackupCryptoError, BackupFormatError, BackupKeyError, BackupLimitError,
    BackupStorageError, MessageConflictError, RepositoryTransactionError, ValidationError,
)
from client.recovery.models import AccountContext, BackupConfig
from client.recovery.recovery import RecoveryManager, RecoveryRequestManager
from client.storage.devices import DeviceRepository
from client.storage.migrations import LocalDatabaseError


class BackupStatus(StrEnum):
    KEY_CREATED = "key_created"
    KEY_ROTATED = "key_rotated"
    READY = "ready"
    NOT_CONFIGURED = "not_configured"
    DEVICE_REQUIRED = "device_required"
    REVOKED = "revoked"
    PROVIDER_FAILED = "provider_failed"
    BACKED_UP = "backed_up"
    PREVIEW_READY = "preview_ready"
    RESTORED = "restored"
    PREVIEW_REQUIRED = "preview_required"
    PREVIEW_CHANGED = "preview_changed"
    ALREADY_EXISTS = "already_exists"
    CONFLICT = "conflict"
    KEY_UNAVAILABLE = "key_unavailable"
    INTEGRITY_FAILED = "integrity_failed"
    INVALID_BACKUP = "invalid_backup"
    SCOPE_MISMATCH = "scope_mismatch"
    STORAGE_FAILED = "storage_failed"
    LIMIT_EXCEEDED = "limit_exceeded"
    FAILED = "failed"


@dataclass(frozen=True, slots=True, repr=False)
class BackupConflictView:
    message_id: str
    fields: tuple[str, ...]


@dataclass(frozen=True, slots=True, repr=False)
class BackupOutcome:
    status: BackupStatus
    backup_ref: str | None = None
    total: int = 0
    inserted: int = 0
    skipped: int = 0
    copies_omitted: int = 0
    unverified_omitted: int = 0
    bytes_written: int = 0
    preview_id: str | None = None
    conflicts: tuple[BackupConflictView, ...] = ()
    conflict_count: int = 0
    backups: tuple[str, ...] = ()


_CONFLICT_FIELDS = frozenset({"id", "type", "version", "session_id", "sender_id", "recipient_id",
    "sender_device_id", "recipient_device_id", "sequence", "signature", "nonce", "ciphertext", "created_at", "extensions"})


def _failure(error, backup_ref=None):
    if isinstance(error, MessageConflictError):
        rows = []
        for item in error.conflicts[:25]:
            try:
                identifier = str(uuid.UUID(str(item.message_id)))
            except (ValueError, TypeError):
                identifier = ""
            fields = tuple(sorted({field if field in _CONFLICT_FIELDS else "other" for field in item.differing_fields}))
            rows.append(BackupConflictView(identifier, fields))
        return BackupOutcome(BackupStatus.CONFLICT, backup_ref, conflicts=tuple(rows), conflict_count=len(error.conflicts))
    for category, status in ((AccountScopeError, BackupStatus.SCOPE_MISMATCH),
            (BackupKeyError, BackupStatus.KEY_UNAVAILABLE), (BackupCryptoError, BackupStatus.INTEGRITY_FAILED),
            (BackupLimitError, BackupStatus.LIMIT_EXCEEDED), (BackupFormatError, BackupStatus.INVALID_BACKUP),
            (ValidationError, BackupStatus.INVALID_BACKUP), (BackupStorageError, BackupStatus.STORAGE_FAILED),
            (RepositoryTransactionError, BackupStatus.STORAGE_FAILED), (LocalDatabaseError, BackupStatus.STORAGE_FAILED)):
        if isinstance(error, category):
            return BackupOutcome(status, backup_ref)
    return BackupOutcome(BackupStatus.FAILED, backup_ref)


def _create_backup(repository, storage, provider, account, ref):
    """Strangers can fill the receive journal, so unverified messages give way before a backup fails."""
    count, size = repository.snapshot_size(account.account_id)
    limits = BackupConfig()
    fits = count <= limits.max_messages and size <= limits.max_backup_bytes
    for selection in ("all", "restored", "verified") if fits else ("restored", "verified"):
        try:
            result = BackupManager(replace(repository, selection=selection), storage,
                                   key_provider=provider).create_backup(account, ref)
            return result, max(0, count - result.message_count)
        except BackupLimitError:
            if selection == "verified":
                raise


class _GuardedKeys:
    def __init__(self, provider, owner, guard):
        self._provider, self._owner, self._guard = provider, owner, guard

    def backup_scope(self, account, *, restore):
        self._guard()
        return backup_scope(self._provider, account, restore=restore)

    def check_current(self):
        self._guard()

    def get_active_key_id(self, owner):
        self._guard()
        if owner != self._owner:
            raise AccountScopeError("Backup key account mismatch")
        value = self._provider.get_active_key_id(owner)
        self._guard()
        return value

    def get_backup_key(self, owner, key_id):
        self._guard()
        if owner != self._owner:
            raise AccountScopeError("Backup key account mismatch")
        value = self._provider.get_backup_key(owner, key_id)
        self._guard()
        return value


class _GuardedStorage:
    def __init__(self, storage, guard):
        self._storage, self._guard = storage, guard

    def exists(self, ref):
        self._guard()
        return self._storage.exists(ref)

    def read_bytes(self, ref, *, max_bytes=None):
        self._guard()
        data = self._storage.read_bytes(ref, max_bytes=max_bytes)
        self._guard()
        return data

    def write_atomic(self, ref, data):
        self._guard()
        result = self._storage.write_atomic(ref, data)
        self._guard()
        return result


class _BackupInput:
    """Give P4 exactly the bounded encrypted bytes whose digest was checked."""
    def __init__(self, ref, data, guard):
        self._ref, self._data, self._guard = ref, data, guard

    def read_bytes(self, ref, *, max_bytes=None):
        self._guard()
        if ref != self._ref:
            raise BackupStorageError("Backup input mismatch")
        if max_bytes is not None and len(self._data) > max_bytes:
            raise BackupLimitError("Backup input too large")
        return self._data

    def exists(self, ref):
        return ref == self._ref

    def write_atomic(self, ref, data):
        raise BackupStorageError("Restore input is read-only")


class BackupService:
    @property
    def configured(self):
        return self._security is not None and (not self._managed or self._ready is not None)

    def __init__(self, auth, database, data_dir, *, security_provider=None, archive=None):
        self._archive = archive
        self._auth, self._database, self._data_dir = auth, database, data_dir
        self._security = security_provider
        self._managed = callable(getattr(security_provider, "provision", None))
        self._ready = None
        self._storage, self._lock = StorageWork(), asyncio.Lock()
        self._epoch, self._preview = 0, None
        self._unsubscribe = auth.subscribe_invalidation(self.invalidate)

    def invalidate_preview(self):
        self._epoch += 1
        self._preview = None

    def invalidate(self):
        self.invalidate_preview()
        self._ready = None

    async def discover(self, context):
        if not self._managed:
            return
        epoch = self._epoch
        keys = await self._security.backup_keys(context)
        if epoch != self._epoch or not self._auth.accepts(context):
            raise StaleOperationError()
        self._ready = context if keys is not None else None

    async def change_key(self, origin, *, rotate):
        async def operation(context):
            async with self._lock:
                if origin != context.stamp or not self._auth.accepts(origin):
                    raise StaleOperationError()
                if not self._managed or context.device_id is None:
                    return BackupOutcome(BackupStatus.NOT_CONFIGURED)
                self._preview = None
                epoch = self._epoch

                def guard():
                    if epoch != self._epoch or not self._auth.accepts(origin):
                        raise StaleOperationError()

                try:
                    status = await self._storage.run(lambda: DeviceRepository(
                        self._database, context.scope).get_status(context.device_id))
                    guard()
                    if status != "active":
                        return BackupOutcome(BackupStatus.DEVICE_REQUIRED)
                    if rotate:
                        keys = await self._security.backup_keys(origin)
                        if keys is None:
                            return BackupOutcome(BackupStatus.KEY_UNAVAILABLE)
                        active = await self._storage.run(lambda: keys.get_active_key_id(uuid.UUID(context.scope.account_id)))
                        guard()
                        await self._security.rotate(origin, active)
                    else:
                        await self._security.provision(origin)
                except (asyncio.CancelledError, StaleOperationError):
                    raise
                except Exception:
                    guard()
                    return BackupOutcome(BackupStatus.KEY_UNAVAILABLE)
                guard()
                self._ready = origin
                return BackupOutcome(BackupStatus.KEY_ROTATED if rotate else BackupStatus.KEY_CREATED)
        return await self._auth.run(operation)

    async def view(self, *, origin=None):
        return await self._run("view", origin=origin)

    async def create(self, backup_ref, *, origin=None):
        return await self._run("create", backup_ref, origin=origin)

    async def preview(self, backup_ref, *, origin=None):
        return await self._run("preview", backup_ref, origin=origin)

    async def restore(self, backup_ref, preview_id, *, origin=None):
        return await self._run("restore", backup_ref, preview_id, origin=origin)

    async def _run(self, action, backup_ref=None, preview_id=None, *, origin=None):
        epoch = self._epoch
        async def operation(context):
            cancelled = threading.Event()
            check_keys = None
            def guard():
                if (cancelled.is_set() or epoch != self._epoch or not self._auth.accepts(context.stamp)
                        or (origin is not None and origin != context.stamp)):
                    raise StaleOperationError()
                if check_keys is not None:
                    check_keys()
            try:
                async with self._lock:
                    await self._storage.drain()
                    guard()
                    if action != "view":
                        preview, self._preview = self._preview, None
                    else:
                        preview = None
                    if self._security is None or self._managed and self._ready != context.stamp:
                        return BackupOutcome(BackupStatus.NOT_CONFIGURED)
                    if context.device_id is None:
                        return BackupOutcome(BackupStatus.DEVICE_REQUIRED)
                    try:
                        if self._managed and action in ("preview", "restore"):
                            keys = await self._security.restore_keys(context.stamp)
                        else:
                            keys = await self._security.backup_keys(context.stamp)
                    except (asyncio.CancelledError, StaleOperationError):
                        raise
                    except Exception:
                        guard()
                        return BackupOutcome(BackupStatus.PROVIDER_FAILED)
                    guard()
                    if keys is None:
                        return BackupOutcome(BackupStatus.KEY_UNAVAILABLE if self._managed else BackupStatus.NOT_CONFIGURED)
                    if self._managed:
                        check_keys = keys.check_current
                    if any(not callable(getattr(keys, method, None)) for method in ("get_backup_key", "get_active_key_id")):
                        return BackupOutcome(BackupStatus.PROVIDER_FAILED)
                    def work():
                        guard()
                        status = DeviceRepository(self._database, context.scope).get_status(context.device_id)
                        if status != "active":
                            return BackupOutcome(BackupStatus.REVOKED if status == "revoked" else BackupStatus.DEVICE_REQUIRED), None
                        server_dir = hashlib.sha256(context.scope.server_url.encode()).hexdigest()
                        root = self._data_dir / "backups" / server_dir / context.scope.account_id
                        if action == "view":
                            local = LocalFileBackupStorage(root)
                            names = []
                            for index, path in enumerate(local.base_dir.iterdir()):
                                if index >= 1000:
                                    break
                                try:
                                    if local.exists(path.name):
                                        names.append(path.name)
                                except BackupStorageError:
                                    continue
                            guard()
                            return BackupOutcome(BackupStatus.READY, backups=tuple(sorted(names, reverse=True)[:100])), None
                        try:
                            ref = validate_backup_ref(backup_ref)
                        except BackupStorageError:
                            return BackupOutcome(BackupStatus.INVALID_BACKUP), None
                        if action == "restore" and (preview is None or preview[:3] != (context.stamp, epoch, ref)
                                                   or preview_id != preview[4]):
                            return BackupOutcome(BackupStatus.PREVIEW_REQUIRED, ref), None
                        guard()
                        storage = _GuardedStorage(LocalFileBackupStorage(root, commit_guard=guard), guard)
                        archive = self._archive.repository(context.stamp) if self._managed and self._archive else None
                        repository = RecoveryRepositoryAdapter(self._database, context.scope,
                                                               transaction_guard=guard, archive=archive)
                        account = AccountContext(uuid.UUID(context.scope.account_id), context.device_id)
                        provider = _GuardedKeys(keys, account.account_id, guard)
                        if action == "create":
                            if storage.exists(ref):
                                return BackupOutcome(BackupStatus.ALREADY_EXISTS, ref), None
                            result, unverified = _create_backup(repository, storage, provider, account, ref)
                            return BackupOutcome(BackupStatus.BACKED_UP, ref, total=result.message_count,
                                                 bytes_written=result.bytes_written, unverified_omitted=unverified,
                                                 copies_omitted=len(repository.omitted)), None
                        data = storage.read_bytes(ref, max_bytes=BackupConfig().max_backup_bytes)
                        digest = hashlib.sha256(data).digest()
                        if action == "restore" and digest != preview[3]:
                            return BackupOutcome(BackupStatus.PREVIEW_CHANGED, ref), None
                        manager = RecoveryManager(repository, _BackupInput(ref, data, guard), key_provider=provider)
                        _, result = RecoveryRequestManager().execute_same_device_restore(account, manager, ref, dry_run=action == "preview")
                        return BackupOutcome(BackupStatus.PREVIEW_READY if action == "preview" else BackupStatus.RESTORED,
                            ref, total=result.total_in_backup, inserted=result.inserted, skipped=result.skipped,
                            copies_omitted=len(repository.omitted)), digest
                    try:
                        outcome, digest = await self._storage.run(work)
                    except (asyncio.CancelledError, StaleOperationError):
                        raise
                    except Exception as error:
                        check_keys = None
                        guard()
                        return _failure(error)
                    check_keys = None
                    guard()
                    if outcome.status == BackupStatus.PREVIEW_READY:
                        token = str(uuid.uuid4())
                        self._preview = (context.stamp, epoch, outcome.backup_ref, digest, token)
                        outcome = replace(outcome, preview_id=token)
                    return outcome
            except asyncio.CancelledError:
                cancelled.set()
                raise
        return await self._auth.run(operation)

    async def drain(self):
        await self._storage.drain()

    async def close(self):
        self.invalidate()
        self._unsubscribe()
        await self._storage.close()
