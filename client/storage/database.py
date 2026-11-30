"""Open the local SQLite database and upgrade it before use."""

from __future__ import annotations

import sqlite3
from contextlib import closing
from pathlib import Path

from client.storage.migrations import LocalDatabaseError, migrate

DATABASE_FILENAME = "client.sqlite3"


class LocalDatabase:
    def __init__(self, path: Path | str):
        self.path = Path(path)

    def connect(self) -> sqlite3.Connection:
        """Return an upgraded connection. The caller must close it after use.

        Connections use normal sqlite3 transaction handling, so ``with conn``
        commits or rolls back repository writes. Each worker opens its own
        connection; sqlite3's thread ownership check remains enabled.
        """
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            connection = sqlite3.connect(self.path, timeout=5.0, isolation_level="DEFERRED")
            try:
                connection.row_factory = sqlite3.Row
                connection.execute("PRAGMA foreign_keys = ON")
                migrate(connection)
                return connection
            except BaseException:
                connection.close()
                raise
        except (OSError, sqlite3.Error):
            raise LocalDatabaseError("Local database could not be opened") from None

    def initialize(self) -> None:
        """Create or upgrade the file and close the connection."""
        with closing(self.connect()):
            pass
