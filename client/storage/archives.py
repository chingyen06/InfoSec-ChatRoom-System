"""Optional, device-local ciphertext rows. Join P2 transactions for snapshot and restore."""

from contextlib import closing
from time import time

from client.device.archive import ArchiveExpired, MAX_RECORD, open_record
from client.device.archive_keys import ArchiveError, ArchiveOmitted, RETENTION
from client.domain.messages import MessageEnvelope


def maintain_archives(database, context, *, initialize=False, revoke=False):
    if not database.path.exists() and not initialize:
        return
    with closing(database.connect()) as db, db:
        if initialize:
            db.execute("""CREATE TABLE IF NOT EXISTS encrypted_history (
                server_url TEXT NOT NULL, account_id TEXT NOT NULL, device_id TEXT NOT NULL,
                message_id TEXT NOT NULL, captured INTEGER NOT NULL, record BLOB NOT NULL,
                PRIMARY KEY (server_url,account_id,device_id,message_id),
                FOREIGN KEY (server_url,account_id,message_id)
                    REFERENCES envelopes(server_url,account_id,message_id) ON DELETE CASCADE)""")
        elif not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='encrypted_history'").fetchone():
            return
        db.execute("DELETE FROM encrypted_history WHERE captured<=?", (int(time()) - RETENTION,))
        if revoke:
            db.execute("DELETE FROM encrypted_history WHERE server_url=? AND account_id=? AND device_id=?",
                       (context.scope.server_url, context.scope.account_id, context.device_id))


class ArchivePeerDenied(ArchiveOmitted):
    """A local revocation decision covers the peer of this copy."""


class ArchiveRepository:
    def __init__(self, database, grant, allowed):
        self.database, self.grant, self.allowed = database, grant, allowed
        ctx = grant.context
        self.scope = ctx.scope
        self._prefix = ctx.scope.server_url, ctx.scope.account_id, ctx.device_id

    def check_peer(self, message, kind):
        fields = message.to_message_out()
        peer = "sender" if kind == "received" else "recipient"
        allowed = self.allowed(self.grant.context, fields[peer + "_id"], fields[peer + "_device_id"]) is True
        # A denial of this device or login fails here, so it is never mistaken for a denied peer.
        self.grant.check()
        if not allowed:
            raise ArchivePeerDenied("Archive access denied")

    def _row(self, db, identifier):
        return db.execute("SELECT captured,substr(record,1,?) FROM encrypted_history "
                          "WHERE server_url=? AND account_id=? AND device_id=? AND message_id=?",
                          (MAX_RECORD + 1, *self._prefix, identifier)).fetchone()

    def _read(self, db, message):
        row = self._row(db, message.id)
        if row is None or row[0] <= int(time()) - RETENTION:
            return None
        kind, captured, content = open_record(self.grant, message, row[1])
        if row[0] != captured:
            raise ArchiveError("Archive time mismatch")
        self.check_peer(message, kind)
        return kind, captured, content, row[1]

    def read(self, identifier):
        with closing(self.database.connect()) as db, db:
            db.execute("BEGIN DEFERRED")
            row = db.execute("SELECT raw_json FROM envelopes WHERE server_url=? AND account_id=? AND message_id=?",
                             (*self._prefix[:2], identifier)).fetchone()
            if row is not None:
                message = MessageEnvelope(row[0])
                if message.id != identifier:
                    raise ArchiveError("Archive identifier mismatch")
                result = self._read(db, message)
                if result is not None:
                    return (*result[:3], message)

    def export(self, db, message):
        """Raises ArchiveOmitted when only this copy must be left out."""
        result = self._read(db, message)
        return None if result is None else result[3].decode("ascii")

    def import_record(self, db, message, blob, *, dry_run):
        """Raises ArchiveOmitted, before any write, when only this copy must be left out."""
        kind, captured, _ = open_record(self.grant, message, blob)
        self.check_peer(message, kind)
        previous = self._row(db, message.id)
        if previous is not None:
            if tuple(previous) != (captured, blob):
                raise ArchiveError("Archive conflict")
            return
        if not dry_run:
            db.execute("INSERT INTO encrypted_history VALUES (?,?,?,?,?,?)",
                       (*self._prefix, message.id, captured, blob))
            self.grant.check()

    def save(self, message, blob):
        with closing(self.database.connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT raw_json FROM envelopes WHERE server_url=? AND account_id=? AND message_id=?",
                             (*self._prefix[:2], message.id)).fetchone()
            if row is None or MessageEnvelope(row[0]) != message:
                raise ArchiveError("Archive envelope mismatch")
            try:
                self.import_record(db, message, blob, dry_run=False)
            except ArchiveExpired:
                pass
