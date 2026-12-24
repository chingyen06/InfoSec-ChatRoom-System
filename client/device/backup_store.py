"""Synchronous operations for a worker bound to one login and unlock grant.

Use a trusted local device root. The device lock also serializes binding and
revocation. Each operation reopens both authenticated files, without caching
secret material. An older complete valid vault can still be rolled back.
"""

from pathlib import Path

from client.application.context import ContextStamp
from client.device import _backup_container, _container
from client.device._files import _read, _transaction, _write
from client.device._live import _Binding, _generation
from client.device.backup_keys import (
    BackupKeySet, KeyFailure, KeyPurpose, KeyState, KeyUse, RecoveryKeyError,
)


class BackupKeyStore:
    """Both callbacks must belong to the same revocable grant and be thread-safe."""

    def __init__(self, root, context: ContextStamp, unlock, *, authorized):
        if type(context) is not ContextStamp or context.device_id is None:
            raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)
        self._root = Path(root)
        self._context = context
        self._unlock = unlock
        self._authorized = authorized
        self._binding = None
        self._snapshot = None

    def check_current(self):
        try:
            self._guard()
            if self._snapshot is None or any(_generation(path) != version for path, version in self._snapshot):
                raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)
        except Exception:
            raise RecoveryKeyError(KeyFailure.UNAUTHORIZED) from None

    def pin(self):
        """Keep a single vault generation for the lifetime of a queued backup job."""
        self._guard()
        with _transaction(self._root, self._context.scope) as path:
            if path is None:
                raise RecoveryKeyError(KeyFailure.MISSING)
            self._snapshot = tuple((p, _generation(p)) for p in (path, path.with_name("backup.v1")))

    def _guard(self):
        if self._binding is not None and self._binding.stopped.is_set():
            raise RecoveryKeyError(KeyFailure.REVOKED)
        if self._authorized() is not True:
            raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)

    def _access(self, operation, *, write=False, create=False):
        try:
            self._guard()
            scope = self._context.scope
            with _transaction(self._root, scope) as device_path:
                if device_path is None:
                    raise RecoveryKeyError(KeyFailure.MISSING)
                self._guard()
                if self._snapshot is not None:
                    self.check_current()
                secret = self._unlock(scope)
                if type(secret) is not bytes or not 1 <= len(secret) <= 1024:
                    raise RecoveryKeyError(KeyFailure.LOCKED)
                identity = _container._open(_read(device_path), scope, secret).identity
                if identity is None or identity.device_id != self._context.device_id:
                    raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)
                if self._binding is None:
                    self._binding = _Binding(self._root, identity)
                if self._binding.identity != identity:
                    raise RecoveryKeyError(KeyFailure.UNAUTHORIZED)
                self._guard()
                path = device_path.with_name("backup.v1")
                try:
                    blob = _read(path, limit=_backup_container._LIMIT)
                except _container.MissingKeys:
                    if not create:
                        raise
                    blob = None
                keys = (BackupKeySet(identity) if blob is None else
                        _backup_container._open(blob, identity, secret))
                self._guard()
                result = operation(keys, identity)
                if write:
                    sealed = _backup_container._seal(keys, secret)
                    _write(path, sealed, create=blob is None, limit=_backup_container._LIMIT, guard=self._guard)
                if self._snapshot is not None:
                    self.check_current()
                self._guard()
                return result
        except RecoveryKeyError:
            raise
        except _container.LockedKeys:
            raise RecoveryKeyError(KeyFailure.LOCKED) from None
        except _container.MissingKeys:
            raise RecoveryKeyError(KeyFailure.MISSING) from None
        except _container.RevokedKeys:
            raise RecoveryKeyError(KeyFailure.REVOKED) from None
        except Exception:
            raise RecoveryKeyError(KeyFailure.CORRUPT) from None

    def create(self) -> str:
        return self._access(BackupKeySet.create, create=True, write=True)

    def rotate(self, active_id: str) -> str:
        return self._access(lambda keys, identity: keys.rotate(identity, active_id), write=True)

    def retire(self, key_id: str, state: KeyState) -> None:
        self._access(lambda keys, identity: keys.retire(identity, key_id, state), write=True)

    def active_id(self) -> str:
        return self._access(BackupKeySet.active_id)

    def require_readable(self) -> None:
        def check(keys, identity):
            if not any(keys.state(identity, ref) in (KeyState.ACTIVE, KeyState.DECRYPT_ONLY)
                       for ref in keys._keys):
                raise RecoveryKeyError(KeyFailure.MISSING)

        self._access(check)

    def _key_for(self, key_id: str, use: KeyUse) -> bytes:
        return self._access(lambda keys, identity: keys._key_for(
            identity, key_id, purpose=KeyPurpose.BACKUP, use=use))
