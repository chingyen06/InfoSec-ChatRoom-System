"""Ciphertext-first receive journal using existing envelope/message_states stores.

PROCESSING is committed before calling crypto. An interrupted marker cannot be
cleared into a fresh live decrypt attempt. State completion is a separate atomic
transaction; an in-memory proof can retry ONLY that transaction. No replay/key
state is persisted or reset, and is_read is never modified.
"""

import sqlite3
from contextlib import closing
from dataclasses import dataclass

from client.domain.context import AccountScope, normalize_uuid
from client.domain.messages import MessageEnvelope
from client.domain.receiving import COMPLETION_STATES, PROCESSING, UNCERTAIN, ReceiveCompletion
from client.storage.database import LocalDatabase
from client.storage.messages import MessageConflict, MessageConflictError, MessageRepository, restore_message
from client.storage.migrations import LocalDatabaseError


class ReceiveStorageError(LocalDatabaseError):
    def __init__(self):
        super().__init__("Incoming message state could not be read or saved")


@dataclass(frozen=True, slots=True, repr=False)
class ReceiveRecord:
    envelope: MessageEnvelope
    verification_state: str
    decryption_state: str
    is_read: bool
    last_error_code: str | None


@dataclass(frozen=True)
class ReceiveRepository:
    database: LocalDatabase
    scope: AccountScope

    def _owner(self, local_device_id, envelope):
        try:
            device = normalize_uuid(local_device_id)
            data = envelope.to_message_out()
            if (data["recipient_id"], data["recipient_device_id"]) != (self.scope.account_id, device):
                raise ValueError
            if ((data["sender_id"], data["sender_device_id"]) == (self.scope.account_id, device)
                    or data["version"] != 2 or data["type"] != "message"):
                raise ValueError
            return device
        except (ValueError, TypeError, AttributeError):
            raise ReceiveStorageError() from None

    def _select(self, connection, device, message_id):
        row = connection.execute(
            "SELECT e.raw_json,s.verification_state,s.decryption_state,s.is_read,s.last_error_code "
            "FROM envelopes e JOIN message_states s USING(server_url,account_id,message_id) "
            "WHERE e.server_url=? AND e.account_id=? AND e.message_id=? AND e.recipient_id=? AND e.recipient_device_id=?",
            (self.scope.server_url, self.scope.account_id, message_id, self.scope.account_id, device),
        ).fetchone()
        if row is None:
            return None
        envelope = restore_message(self.scope, message_id, row[0])
        self._owner(device, envelope)
        return ReceiveRecord(envelope, row[1], row[2], bool(row[3]), row[4])

    def _same(self, stored, envelope):
        if stored is None:
            raise ReceiveStorageError()
        differences = stored.envelope.differing_fields(envelope)
        if differences:
            raise MessageConflictError((MessageConflict(envelope.id, differences),))

    def stage(self, device, envelope):
        device = self._owner(device, envelope)
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    MessageRepository(self.database, self.scope).save_message_in_transaction(connection, envelope)
                    record = self._select(connection, device, envelope.id)
                    if record is None:
                        raise ReceiveStorageError()
                return record
            except sqlite3.Error:
                raise ReceiveStorageError() from None

    def get(self, device, message_id):
        try:
            device, message_id = normalize_uuid(device), normalize_uuid(message_id)
        except ValueError:
            raise ReceiveStorageError() from None
        with closing(self.database.connect()) as connection:
            try:
                return self._select(connection, device, message_id)
            except sqlite3.Error:
                raise ReceiveStorageError() from None

    def claim(self, device, envelope):
        device = self._owner(device, envelope)
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    record = self._select(connection, device, envelope.id)
                    self._same(record, envelope)
                    if (record.verification_state, record.decryption_state, record.last_error_code) != ("pending", "pending", None):
                        return False
                    connection.execute("UPDATE message_states SET last_error_code=?, "
                                       "updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE server_url=? AND account_id=? AND message_id=?",
                                       (PROCESSING, self.scope.server_url, self.scope.account_id, envelope.id))
                return True
            except sqlite3.Error:
                raise ReceiveStorageError() from None

    def complete(self, device, envelope, completion: ReceiveCompletion):
        device = self._owner(device, envelope)
        if type(completion) is not ReceiveCompletion:
            raise ReceiveStorageError()
        verification, decryption, code = COMPLETION_STATES[completion]
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    record = self._select(connection, device, envelope.id)
                    self._same(record, envelope)
                    if (record.verification_state, record.decryption_state) == (verification, decryption) and record.last_error_code == code:
                        return record
                    if (record.verification_state, record.decryption_state) != ("pending", "pending") or record.last_error_code not in (PROCESSING, UNCERTAIN):
                        raise ReceiveStorageError()
                    connection.execute("UPDATE message_states SET verification_state=?,decryption_state=?,last_error_code=?, "
                                       "updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') WHERE server_url=? AND account_id=? AND message_id=?",
                                       (verification, decryption, code, self.scope.server_url, self.scope.account_id, envelope.id))
                    record = self._select(connection, device, envelope.id)
                return record
            except sqlite3.Error:
                raise ReceiveStorageError() from None

    def recover_interrupted(self, device):
        try:
            device = normalize_uuid(device)
        except ValueError:
            raise ReceiveStorageError() from None
        with closing(self.database.connect()) as connection:
            try:
                with connection:
                    return connection.execute(
                        "UPDATE message_states SET last_error_code=?,updated_at=strftime('%Y-%m-%dT%H:%M:%fZ','now') "
                        "WHERE server_url=? AND account_id=? "
                        "AND verification_state='pending' AND decryption_state='pending' AND last_error_code=? "
                        "AND message_id IN (SELECT message_id FROM envelopes WHERE server_url=? AND account_id=? "
                        "AND recipient_id=? AND recipient_device_id=?)",
                        (UNCERTAIN, self.scope.server_url, self.scope.account_id, PROCESSING,
                         self.scope.server_url, self.scope.account_id, self.scope.account_id, device),
                    ).rowcount
            except sqlite3.Error:
                raise ReceiveStorageError() from None
