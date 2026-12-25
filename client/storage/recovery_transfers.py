"""Transfers are bound to one target login. Durable replay markers contain no secrets."""

from contextlib import closing

from client.recovery.errors import AuthorizationRequiredError


def _one(cursor):
    if cursor.rowcount != 1:
        raise AuthorizationRequiredError("Inactive transfer")


class TransferLedger:
    def __init__(self, database, context):
        self.database = database
        self.device = context.device_id
        self.login = context.login_id

    def reconcile(self):
        with closing(self.database.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("""CREATE TABLE IF NOT EXISTS recovery_transfers (
                request_id TEXT PRIMARY KEY NOT NULL, target TEXT NOT NULL, login TEXT NOT NULL,
                ref TEXT UNIQUE, state TEXT NOT NULL
                CHECK(state IN ('pending','verified','imported','consumed','failed')))""")
            db.execute("""CREATE TABLE IF NOT EXISTS recovery_transfer_ids (
                key_id TEXT PRIMARY KEY NOT NULL, request_id TEXT NOT NULL)""")
            abandoned = db.execute("SELECT request_id FROM recovery_transfers WHERE target=? AND login<>? "
                                   "AND state IN ('pending','verified','imported')",
                                   (self.device, self.login)).fetchall()
            for (request,) in abandoned:
                db.execute("UPDATE recovery_grants SET state='closed' WHERE request_id=? "
                           "AND state IN ('pending','authorized')", (request,))
                db.execute("UPDATE recovery_transfers SET state='failed' WHERE request_id=?", (request,))

    def register(self, db, request):
        db.execute("INSERT INTO recovery_transfers VALUES (?,?,?,NULL,'pending')",
                   (request, self.device, self.login))

    def verify(self, terms, ref):
        with closing(self.database.connect()) as db, db:
            _one(db.execute("UPDATE recovery_transfers SET state='verified',ref=? WHERE request_id=? "
                            "AND target=? AND login=? AND state='pending' AND EXISTS "
                            "(SELECT 1 FROM recovery_grants WHERE request_id=? AND grant_id=? AND state='pending')",
                            (ref, terms.request_id, self.device, self.login, terms.request_id, terms.grant_id)))

    def install(self, terms, ref, check):
        with closing(self.database.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            for identifier in (terms.backup_key, *terms.archive_keys):
                db.execute("INSERT INTO recovery_transfer_ids VALUES (?,?)", (identifier, terms.request_id))
            _one(db.execute("UPDATE recovery_transfers SET state='imported' WHERE request_id=? "
                            "AND ref=? AND state='verified'", (terms.request_id, ref)))
            check()

    def consume(self, db, ref):
        _one(db.execute("UPDATE recovery_transfers SET state='consumed' WHERE ref=? AND target=? "
                        "AND login=? AND state='imported'", (ref, self.device, self.login)))

    def fail(self, request):
        with closing(self.database.connect()) as db, db:
            db.execute("UPDATE recovery_transfers SET state='failed' WHERE request_id=? AND target=? "
                       "AND login=? AND state NOT IN ('failed','consumed')", (request, self.device, self.login))
