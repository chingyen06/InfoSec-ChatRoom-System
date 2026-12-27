"""Persist local device metadata/references only; never private or session keys."""

import sqlite3
from contextlib import closing
from dataclasses import dataclass

from client.domain.context import AccountScope, AccountScopeError, normalize_uuid
from client.storage.database import LocalDatabase
from client.storage.messages import MessageStorageError


@dataclass(frozen=True)
class DeviceRepository:
    database: LocalDatabase
    scope: AccountScope

    def get_status(self, device_id):
        try:
            device_id = normalize_uuid(device_id)
        except ValueError:
            raise AccountScopeError("Local device identifier must be a UUID") from None
        if not self.database.path.is_file():
            return None
        with closing(self.database.connect()) as connection:
            try:
                row = connection.execute("SELECT status FROM local_devices WHERE server_url=? AND account_id=? AND device_id=?",
                                         (self.scope.server_url, self.scope.account_id, device_id)).fetchone()
            except sqlite3.Error:
                raise MessageStorageError("Local device state could not be read") from None
        return row[0] if row else None

    def save_current(self, device_id, name, x_public, e_public, x_reference, e_reference):
        try:
            device_id = normalize_uuid(device_id)
        except ValueError:
            raise AccountScopeError("Local device identifier must be a UUID") from None
        if (type(name) is not str or not 1 <= len(name) <= 64
                or any(type(value) is not str or not value for value in (x_public, e_public, x_reference, e_reference))):
            raise AccountScopeError("Local device metadata is incomplete")
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("UPDATE local_devices SET is_current = 0 WHERE server_url = ? AND account_id = ?",
                                       (self.scope.server_url, self.scope.account_id))
                    connection.execute(
                        """INSERT INTO local_devices (
                            server_url, account_id, device_id, name, x25519_public_key, ed25519_public_key,
                            x25519_key_ref, ed25519_key_ref, status, is_current
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', 1)
                        ON CONFLICT (server_url, account_id, device_id) DO UPDATE SET
                            name=excluded.name, x25519_public_key=excluded.x25519_public_key,
                            ed25519_public_key=excluded.ed25519_public_key,
                            x25519_key_ref=excluded.x25519_key_ref, ed25519_key_ref=excluded.ed25519_key_ref,
                            status='active', is_current=1, updated_at=strftime('%Y-%m-%dT%H:%M:%fZ', 'now')""",
                        (self.scope.server_url, self.scope.account_id, device_id, name, x_public, e_public, x_reference, e_reference),
                    )
            except sqlite3.Error:
                raise MessageStorageError("Local device metadata could not be saved") from None

    def clear_current(self, device_id=None, *, status="missing_keys", exact=False):
        """Preserve existing references; absence must not silently create a device."""
        if status not in ("missing_keys", "revoked") or type(exact) is not bool:
            raise AccountScopeError("Local unavailable device state is invalid")
        if device_id is not None:
            try:
                device_id = normalize_uuid(device_id)
            except ValueError:
                raise AccountScopeError("Local device identifier must be a UUID") from None
        if not self.database.path.is_file():
            return
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute(
                        """UPDATE local_devices SET is_current=0,
                            status=CASE WHEN status='revoked' THEN status
                                WHEN ?='revoked' AND device_id=? THEN 'revoked' ELSE 'missing_keys' END,
                            updated_at=strftime('%Y-%m-%dT%H:%M:%fZ', 'now')
                            WHERE server_url=? AND account_id=? AND (device_id=? OR (is_current=1 AND ?=0))""",
                        (status, device_id, self.scope.server_url, self.scope.account_id, device_id, exact),
                    )
            except sqlite3.Error:
                raise MessageStorageError("Local device state could not be updated") from None
