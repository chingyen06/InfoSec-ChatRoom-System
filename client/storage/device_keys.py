"""Nonsecret creation intent and local identity metadata in existing account settings."""

import json
import sqlite3
from contextlib import closing
from dataclasses import dataclass

from client.storage.messages import MessageStorageError

_SETTING = "member2.device-key-creation.v1"


@dataclass(frozen=True, slots=True)
class LocalKeyRecord:
    creation_started: bool = False
    device_id: str | None = None
    name: str | None = None
    status: str | None = None


class DeviceKeyRepository:
    def __init__(self, database, scope):
        self.database, self.scope = database, scope

    def _read(self, connection):
        row = connection.execute("SELECT settings_json FROM accounts WHERE server_url=? AND account_id=?",
                                 (self.scope.server_url, self.scope.account_id)).fetchone()
        settings = json.loads(row[0]) if row else {}
        if type(settings) is not dict or (_SETTING in settings and settings[_SETTING] is not True):
            raise ValueError
        device = connection.execute(
            "SELECT device_id,name,status FROM local_devices WHERE server_url=? AND account_id=? "
            "ORDER BY is_current DESC,updated_at DESC,device_id LIMIT 1",
            (self.scope.server_url, self.scope.account_id),
        ).fetchone()
        return settings, LocalKeyRecord(settings.get(_SETTING, False), *(tuple(device) if device else (None,) * 3))

    def read(self):
        if not self.database.path.is_file():
            return LocalKeyRecord()
        try:
            with closing(self.database.connect()) as connection:
                return self._read(connection)[1]
        except (sqlite3.Error, ValueError, TypeError):
            raise MessageStorageError("Local key metadata unavailable") from None

    def begin_creation(self, username, guard):
        """Record uncertainty before a non-cancellable provider write; never reset it."""
        try:
            with closing(self.database.connect()) as connection:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    settings, record = self._read(connection)
                    if record.creation_started or record.device_id is not None:
                        return False
                    settings[_SETTING] = True
                    guard()
                    connection.execute(
                        "INSERT INTO accounts(server_url,account_id,username,settings_json) VALUES(?,?,?,?) "
                        "ON CONFLICT(server_url,account_id) DO UPDATE SET settings_json=excluded.settings_json",
                        (self.scope.server_url, self.scope.account_id, username, json.dumps(settings)),
                    )
                    guard()
            return True
        except (sqlite3.Error, ValueError, TypeError):
            raise MessageStorageError("Local key creation state could not be saved") from None
