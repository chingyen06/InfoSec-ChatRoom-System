"""Nonsecret, device-scoped initialization intent; no schema or key changes."""

import json
import sqlite3
from contextlib import closing

from client.storage.messages import MessageStorageError

_SETTING = "member2.trust-creation.v1"


class TrustRepository:
    def __init__(self, database, scope, device_id):
        self.database, self.scope, self.device_id = database, scope, device_id

    def _read(self, connection):
        row = connection.execute("SELECT settings_json FROM accounts WHERE server_url=? AND account_id=?",
                                 (self.scope.server_url, self.scope.account_id)).fetchone()
        settings = json.loads(row[0]) if row else {}
        if type(settings) is not dict:
            raise ValueError
        records = settings.get(_SETTING, {})
        if type(records) is not dict or any(value is not True for value in records.values()):
            raise ValueError
        return settings, records

    def started(self):
        try:
            with closing(self.database.connect()) as connection:
                return self._read(connection)[1].get(self.device_id, False)
        except (sqlite3.Error, ValueError, TypeError):
            raise MessageStorageError("Trust initialization metadata unavailable") from None

    def mark(self, username, guard, *, exclusive=False):
        """Persist uncertainty before SDK creation; this marker is never reset."""
        try:
            with closing(self.database.connect()) as connection:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    settings, records = self._read(connection)
                    if exclusive and records.get(self.device_id, False):
                        return False
                    records[self.device_id] = True
                    settings[_SETTING] = records
                    guard()
                    connection.execute(
                        "INSERT INTO accounts(server_url,account_id,username,settings_json) VALUES(?,?,?,?) "
                        "ON CONFLICT(server_url,account_id) DO UPDATE SET settings_json=excluded.settings_json",
                        (self.scope.server_url, self.scope.account_id, username, json.dumps(settings)),
                    )
                    guard()
            return True
        except (sqlite3.Error, ValueError, TypeError):
            raise MessageStorageError("Trust initialization metadata could not be saved") from None
