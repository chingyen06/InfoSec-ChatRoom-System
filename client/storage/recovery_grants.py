"""One-shot target authorization. Only digests and random identifiers reach disk."""

from contextlib import closing
from dataclasses import dataclass
import sqlite3

from client.recovery.errors import AuthorizationRequiredError
from client.storage.database import LocalDatabase


def _expect(condition):
    if not condition:
        raise AuthorizationRequiredError("Recovery request is not current")


@dataclass(frozen=True, slots=True)
class GrantLedger:
    database: LocalDatabase
    request_id: str
    grant_id: str
    challenge_digest: str

    def _write(self, action):
        try:
            with closing(self.database.connect()) as db, db:
                db.execute("BEGIN IMMEDIATE")
                action(db)
        except sqlite3.Error:
            raise AuthorizationRequiredError("Recovery decision unavailable") from None

    def register(self, on_register=None):
        def insert(db):
            db.execute("""CREATE TABLE IF NOT EXISTS recovery_grants (
                request_id TEXT PRIMARY KEY NOT NULL, grant_id TEXT NOT NULL UNIQUE,
                challenge_digest TEXT NOT NULL UNIQUE, authorization_ref TEXT UNIQUE,
                state TEXT NOT NULL CHECK(state IN ('pending','authorized','consumed','closed')))""")
            db.execute("INSERT INTO recovery_grants VALUES (?,?,?,NULL,'pending')",
                       (self.request_id, self.grant_id, self.challenge_digest))
            if on_register is not None:
                on_register(db, self.request_id)
        self._write(insert)

    @property
    def _key(self):
        return self.request_id, self.grant_id, self.challenge_digest

    def authorize(self, ref, check):
        def update(db):
            _expect(db.execute("UPDATE recovery_grants SET state='authorized', authorization_ref=? "
                               "WHERE request_id=? AND grant_id=? AND challenge_digest=? AND state='pending'",
                               (ref, *self._key)).rowcount == 1)
            check()
        self._write(update)

    def close(self):
        def invalidate(db):
            _expect(db.execute("UPDATE recovery_grants SET state='closed' WHERE request_id=? AND grant_id=? "
                               "AND challenge_digest=? AND state!='consumed'", self._key).rowcount == 1)
        self._write(invalidate)

    def check(self, db, ref):
        _expect(db.execute("SELECT 1 FROM recovery_grants WHERE request_id=? AND grant_id=? "
                           "AND challenge_digest=? AND authorization_ref=? AND state='authorized'",
                           (*self._key, ref)).fetchone() is not None)

    def require_authorized(self, ref):
        with closing(self.database.connect()) as db:
            self.check(db, ref)

    def consume(self, db, ref):
        _expect(db.in_transaction)
        _expect(db.execute("UPDATE recovery_grants SET state='consumed' WHERE request_id=? AND grant_id=? "
                           "AND challenge_digest=? AND authorization_ref=? AND state='authorized'",
                           (*self._key, ref)).rowcount == 1)
