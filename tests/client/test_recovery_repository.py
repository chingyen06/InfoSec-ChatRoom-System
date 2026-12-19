import copy
import json
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from client.domain.context import AccountScope
from client.domain.messages import MessageEnvelope
from client.integrations.recovery_repository import P2_ENVELOPE_EXTENSION, RecoveryRepositoryAdapter
from client.recovery.errors import AccountScopeError, MessageConflictError, RepositoryTransactionError, ValidationError
from client.recovery.interfaces import MessageRepository as P4Repository
from client.recovery.models import MessageRecord, SyncCheckpoint
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository
from client.storage.migrations import LocalDatabaseError
from tests.client.test_messages import ALICE, BOB, CAROL, message_out
from tests.client.test_schema_v2 import SERVER, SESSION


class RecoveryRepositoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-recovery-repository-")
        self.addCleanup(temporary.cleanup)
        self.database = LocalDatabase(Path(temporary.name) / "client.sqlite3")
        self.scope = AccountScope(SERVER, ALICE)
        self.p2 = MessageRepository(self.database, self.scope)
        self.p2.save_account("alice")
        self.adapter = RecoveryRepositoryAdapter(self.database, self.scope)
        self.owner = uuid.UUID(ALICE)

    def payload(self, **changes):
        return message_out(**dict({"session_id": SESSION}, **changes))

    def record(self, **changes):
        return self.adapter.encode_message(self.payload(**changes))

    def checkpoint(self, **changes):
        result = dict(owner_id=self.owner, source_name="recent-peer", cursor="page-2",
                      updated_at=datetime(2026, 12, 19, tzinfo=timezone.utc), is_complete_history=False)
        result.update(changes)
        return SyncCheckpoint(**result)

    def execute(self, sql, args=()):
        with closing(self.database.connect()) as connection:
            with connection:
                return connection.execute(sql, args).fetchall()

    def dump(self):
        tables = ("accounts", "conversations", "envelopes", "message_states", "outbox", "sync_checkpoints", "local_devices")
        return {table: [tuple(row) for row in self.execute("SELECT * FROM " + table + " ORDER BY rowid")]
                for table in tables}

    def test_protocol_and_immutable_fixed_scope(self):
        self.assertIsInstance(self.adapter, P4Repository)
        self.assertNotIn(str(self.database.path), repr(self.adapter))
        with self.assertRaises(FrozenInstanceError):
            self.adapter.scope = AccountScope(SERVER, BOB)
        with self.assertRaises(ValidationError):
            RecoveryRepositoryAdapter(self.database, None)

    def test_codec_preserves_collisions_unknown_fields_and_original_spellings(self):
        payload = self.payload(id=self.payload()["id"].upper(), sender_id=ALICE.upper())
        payload[P2_ENVELOPE_EXTENSION] = {"format_version": "an original unknown field"}
        payload["extensions"][P2_ENVELOPE_EXTENSION] = "nested collision"
        payload["extensions"]["signature"] = "unrelated nested value"
        payload["signature"] = "actual archived signature"
        self.p2.save_message(payload)
        record, = self.adapter.snapshot_messages(self.owner)
        serialized = MessageRecord.from_dict(json.loads(json.dumps(record.to_dict())))
        self.assertEqual(self.adapter.decode_message(serialized).to_message_out(), payload)
        self.assertEqual(serialized.extensions[P2_ENVELOPE_EXTENSION]["message_out"]["sequence"], 2**64 - 1)
        target = LocalDatabase(self.database.path.parent / "restored.sqlite3")
        MessageRepository(target, self.scope).save_account("alice")
        restored = RecoveryRepositoryAdapter(target, self.scope)
        self.assertEqual(restored.import_messages_atomic(self.owner, [serialized]).inserted, 1)
        self.assertEqual(MessageRepository(target, self.scope).get_message(payload["id"]).to_message_out(), payload)

    def test_snapshot_orders_actual_utc_instants_and_preserves_legacy_and_future_data(self):
        payloads = [self.payload(id=str(uuid.uuid4()), created_at=stamp, **changes) for stamp, changes in (
            ("2026-12-01T10:00:00+08:00", {"sender_id": BOB, "recipient_id": ALICE}),
            ("2026-12-01T01:00:00Z", {"version": 1, "nonce": None, "signature": None,
                                    "sequence": None, "sender_device_id": None, "recipient_device_id": None}),
            ("2026-12-01T04:00:00Z", {"type": "future_type", "version": 3, "recipient_id": ALICE}),
        )]
        self.p2.import_messages_atomic(payloads)
        records = self.adapter.snapshot_messages(self.owner)
        self.assertEqual([str(record.id) for record in records], [payloads[i]["id"] for i in (1, 0, 2)])
        self.assertEqual({str(record.id): self.adapter.decode_message(record).to_message_out() for record in records},
                         {payload["id"]: payload for payload in payloads})

    def test_read_results_are_detached_and_do_not_mutate_local_archive(self):
        original = self.payload()
        self.p2.save_message(original)
        record, = self.adapter.snapshot_messages(self.owner)
        record.extensions[P2_ENVELOPE_EXTENSION]["message_out"]["future_metadata"]["label"] = "changed"
        self.assertEqual(self.p2.get_message(original["id"]).to_message_out(), original)
        self.assertNotEqual(self.adapter.snapshot_messages(self.owner)[0].extensions, record.extensions)

    def test_import_counts_batch_and_local_duplicates_without_replacing_first_snapshot(self):
        first, second = self.record(), self.record(id=str(uuid.uuid4()))
        result = self.adapter.import_messages_atomic(self.owner, (record for record in (first, first, second)))
        self.assertEqual((result.inserted, result.skipped, result.conflicts, result.dry_run), (2, 1, (), False))
        again = self.adapter.import_messages_atomic(self.owner, [first, first, second])
        self.assertEqual((again.inserted, again.skipped), (0, 3))
        self.assertEqual(self.adapter.import_messages_atomic(self.owner, []).inserted, 0)

    def test_equivalent_uuid_and_timestamp_aliases_keep_original_storage(self):
        original = self.payload()
        self.p2.save_message(original)
        alias = self.payload(id=original["id"].upper(), sender_id=ALICE.upper(), created_at="2026-12-01T02:20:30.123456Z")
        result = self.adapter.import_messages_atomic(self.owner, [self.adapter.encode_message(alias)])
        self.assertEqual((result.inserted, result.skipped), (0, 1))
        self.assertEqual(self.p2.get_message(original["id"]).to_message_out(), original)

    def test_batch_security_field_conflict_rejects_all_records(self):
        for field, value in (("session_id", str(uuid.uuid4())), ("signature", "different"), ("sequence", 2),
                             ("sender_device_id", str(uuid.uuid4())), ("recipient_device_id", str(uuid.uuid4())),
                             ("version", 3), ("nonce", "different"), ("ciphertext", "different")):
            with self.subTest(field=field):
                with self.assertRaises(MessageConflictError) as caught:
                    self.adapter.import_messages_atomic(self.owner, [self.record(), self.record(**{field: value}),
                                                                    self.record(id=str(uuid.uuid4()))])
                self.assertEqual(caught.exception.conflicts[0].source, "duplicate_in_batch")
                self.assertIn(field, caught.exception.conflicts[0].differing_fields)
                self.assertEqual(self.adapter.snapshot_messages(self.owner), [])

    def test_local_conflict_preserves_every_table_and_checkpoint(self):
        self.p2.save_message(self.payload())
        before = self.dump()
        for field, value in (("session_id", str(uuid.uuid4())), ("signature", "new-signature"),
                             ("future_metadata", {"new": True}), ("sequence", 2)):
            with self.subTest(field=field):
                with self.assertRaises(MessageConflictError) as caught:
                    self.adapter.import_messages_atomic(self.owner, [self.record(id=str(uuid.uuid4())), self.record(**{field: value})],
                                                         checkpoint=self.checkpoint())
                self.assertEqual(caught.exception.conflicts[0].source, "local_repository")
                self.assertEqual(self.dump(), before)

    def test_unknown_json_boolean_and_integer_are_conflicting(self):
        self.adapter.import_messages_atomic(self.owner, [self.record(future_metadata={"flag": True})])
        with self.assertRaises(MessageConflictError):
            self.adapter.import_messages_atomic(self.owner, [self.record(future_metadata={"flag": 1})])

    def test_dry_run_predicts_counts_without_inserts_or_checkpoint_changes(self):
        self.adapter.import_messages_atomic(self.owner, [self.record()], checkpoint=self.checkpoint(cursor="old"))
        self.execute("CREATE TRIGGER forbid_dry_insert BEFORE INSERT ON envelopes BEGIN SELECT RAISE(ABORT,'no write'); END")
        before = self.dump()
        result = self.adapter.import_messages_atomic(self.owner, [self.record(), self.record(id=str(uuid.uuid4()))],
                                                     dry_run=True, checkpoint=self.checkpoint())
        self.assertEqual((result.inserted, result.skipped, result.dry_run), (1, 1, True))
        self.assertEqual(self.dump(), before)
        with self.assertRaises(MessageConflictError):
            self.adapter.import_messages_atomic(self.owner, [self.record(signature="changed")], dry_run=True)
        self.assertEqual(self.dump(), before)

    def test_checkpoint_can_commit_with_no_new_messages_and_roundtrip_null_cursor(self):
        checkpoint = self.checkpoint(source_name="  source  ", cursor=None, is_complete_history=False)
        self.adapter.import_messages_atomic(self.owner, [], checkpoint=checkpoint)
        stored = self.adapter.get_sync_checkpoint(self.owner, " source ")
        self.assertEqual(stored, replace(checkpoint, source_name="source"))
        self.adapter.import_messages_atomic(self.owner, [], checkpoint=self.checkpoint(source_name="source", cursor="new", is_complete_history=True))
        stored = self.adapter.get_sync_checkpoint(self.owner, "source")
        self.assertEqual((stored.cursor, stored.is_complete_history), ("new", True))
        self.assertIsNone(self.adapter.get_sync_checkpoint(self.owner, "absent"))

    def test_checkpoint_failure_rolls_back_messages_conversations_and_states(self):
        self.adapter.import_messages_atomic(self.owner, [], checkpoint=self.checkpoint(cursor="old"))
        self.execute("CREATE TRIGGER reject_checkpoint BEFORE INSERT ON sync_checkpoints "
                     "BEGIN SELECT RAISE(ABORT,'private SQL detail'); END")
        before = self.dump()
        with self.assertRaises(RepositoryTransactionError) as caught:
            self.adapter.import_messages_atomic(self.owner, [self.record()], checkpoint=self.checkpoint())
        self.assertNotIn("private", str(caught.exception))
        self.assertEqual(self.dump(), before)

    def test_mid_batch_message_failure_rolls_back_all_related_rows(self):
        second = str(uuid.uuid4())
        self.execute("CREATE TRIGGER reject_message BEFORE INSERT ON envelopes WHEN NEW.message_id=? "
                     "BEGIN SELECT RAISE(ABORT,'private payload'); END".replace("?", "'" + second + "'"))
        before = self.dump()
        with self.assertRaises(RepositoryTransactionError):
            self.adapter.import_messages_atomic(self.owner, [self.record(), self.record(id=second)], checkpoint=self.checkpoint())
        self.assertEqual(self.dump(), before)

    def test_scope_and_checkpoint_isolation_even_for_conversation_participants(self):
        for scope, owner in ((AccountScope("https://other.example.test", ALICE), self.owner),
                              (AccountScope(SERVER, BOB), uuid.UUID(BOB))):
            with self.subTest(scope=scope):
                MessageRepository(self.database, scope).save_account("fixture")
                adapter = RecoveryRepositoryAdapter(self.database, scope)
                with self.assertRaises(AccountScopeError):
                    adapter.import_messages_atomic(owner, [self.record()])
                adapter.import_messages_atomic(owner, [], checkpoint=replace(self.checkpoint(cursor="foreign"), owner_id=owner))
                self.assertEqual(adapter.get_sync_checkpoint(owner, "recent-peer").cursor, "foreign")
                self.assertEqual(adapter.snapshot_messages(owner), [])
        self.assertIsNone(self.adapter.get_sync_checkpoint(self.owner, "recent-peer"))

    def test_owner_mismatch_is_rejected_before_any_database_access(self):
        with patch.object(LocalDatabase, "connect", side_effect=AssertionError("wrong owner reached DB")):
            for operation in (lambda: self.adapter.snapshot_messages(BOB),
                              lambda: self.adapter.get_messages_by_ids(BOB, []),
                              lambda: self.adapter.import_messages_atomic(BOB, []),
                              lambda: self.adapter.get_sync_checkpoint(BOB, "source")):
                with self.assertRaises(AccountScopeError):
                    operation()

    def test_missing_local_account_is_not_silently_created(self):
        scope = AccountScope(SERVER, CAROL)
        adapter = RecoveryRepositoryAdapter(self.database, scope)
        with self.assertRaises(RepositoryTransactionError):
            adapter.import_messages_atomic(CAROL, [], checkpoint=replace(self.checkpoint(), owner_id=uuid.UUID(CAROL)))
        self.assertEqual(self.execute("SELECT count(*) FROM accounts WHERE account_id=?", (CAROL,))[0][0], 0)

    def test_import_does_not_export_or_restore_read_crypto_or_outbox_state(self):
        self.p2.save_message(self.payload())
        self.execute("UPDATE message_states SET verification_state='verified',decryption_state='decrypted',is_read=1,last_error_code='receive_processing'")
        before = self.dump()
        record, = self.adapter.snapshot_messages(self.owner)
        self.assertNotIn("receive_processing", json.dumps(record.to_dict()))
        self.adapter.import_messages_atomic(self.owner, [record])
        self.assertEqual(self.dump(), before)
        self.adapter.import_messages_atomic(self.owner, [self.record(id=str(uuid.uuid4()))])
        states = self.execute("SELECT verification_state,decryption_state,is_read FROM message_states ORDER BY is_read")
        self.assertEqual(tuple(states[0]), ("pending", "pending", 0))
        self.assertEqual(self.execute("SELECT COUNT(*) FROM outbox")[0][0], 0)

    def test_untagged_unknown_codec_and_inconsistent_projection_are_rejected(self):
        record = self.record()
        for changed in (replace(record, extensions={}), replace(record, ciphertext="changed"),
                        replace(record, sender_id=uuid.UUID(BOB)),
                        replace(record, created_at=datetime(2026, 1, 1, tzinfo=timezone.utc))):
            with self.subTest(record=type(changed).__name__), self.assertRaises(ValidationError):
                self.adapter.import_messages_atomic(self.owner, [changed])
        for version in (True, 2, None):
            extensions = copy.deepcopy(record.extensions)
            extensions[P2_ENVELOPE_EXTENSION]["format_version"] = version
            with self.assertRaises(ValidationError):
                self.adapter.decode_message(replace(record, extensions=extensions))
        extensions = copy.deepcopy(record.extensions)
        extensions["unmapped"] = "must not be lost"
        with self.assertRaises(ValidationError):
            self.adapter.decode_message(replace(record, extensions=extensions))

    def test_mutated_extensions_are_revalidated_before_any_write(self):
        record = self.record()
        record.extensions[P2_ENVELOPE_EXTENSION]["message_out"]["sequence"] = True
        with self.assertRaises(ValidationError):
            self.adapter.import_messages_atomic(self.owner, [record])
        record.extensions["unsafe"] = float("nan")
        with self.assertRaises(ValidationError):
            self.adapter.decode_message(record)
        self.assertEqual(self.adapter.snapshot_messages(self.owner), [])

    def test_invalid_options_and_checkpoint_owner_leave_database_unchanged(self):
        before = self.dump()
        for dry_run in (1, "yes", None):
            with self.assertRaises(ValidationError):
                self.adapter.import_messages_atomic(self.owner, [], dry_run=dry_run)
        with self.assertRaises(AccountScopeError):
            self.adapter.import_messages_atomic(self.owner, [], checkpoint=self.checkpoint(owner_id=BOB))
        for source in ("", "  ", "\ud800", None):
            with self.assertRaises(ValidationError):
                self.adapter.get_sync_checkpoint(self.owner, source)
        with self.assertRaises(ValidationError):
            self.adapter.import_messages_atomic(self.owner, [], checkpoint=self.checkpoint(cursor="\ud800"))
        for values in (None, "not-a-list", [None]):
            with self.assertRaises(ValidationError):
                self.adapter.import_messages_atomic(self.owner, values)
        self.assertEqual(self.dump(), before)

    def test_connection_and_corrupt_archive_errors_use_p4_exceptions_without_details(self):
        with patch.object(LocalDatabase, "connect", side_effect=LocalDatabaseError("private local path")):
            with self.assertRaises(RepositoryTransactionError) as caught:
                self.adapter.snapshot_messages(self.owner)
        self.assertNotIn("private", str(caught.exception))
        self.p2.save_message(self.payload())
        self.execute("UPDATE envelopes SET raw_json='private invalid json'")
        for operation in (lambda: self.adapter.snapshot_messages(self.owner),
                          lambda: self.adapter.get_messages_by_ids(self.owner, [self.payload()["id"]])):
            with self.assertRaises(RepositoryTransactionError) as caught:
                operation()
            self.assertNotIn("private", str(caught.exception))

    def test_bulk_lookup_uses_one_consistent_snapshot_across_sqlite_chunks(self):
        payloads = [self.payload(id=str(uuid.uuid4()), future_metadata={"generation": 1}) for _ in range(502)]
        self.p2.import_messages_atomic(payloads)
        self.execute("PRAGMA journal_mode=WAL")
        entered, release = threading.Event(), threading.Event()
        from client.storage.messages import restore_message
        def paused(*args):
            if not entered.is_set():
                entered.set()
                if not release.wait(4):
                    raise AssertionError("fixture writer did not finish")
            return restore_message(*args)
        with ThreadPoolExecutor(max_workers=1) as pool, patch(
                "client.integrations.recovery_repository.restore_message", paused):
            work = pool.submit(self.adapter.get_messages_by_ids, self.owner, [payload["id"] for payload in payloads])
            try:
                self.assertTrue(entered.wait(4))
                changed = dict(payloads[-1], future_metadata={"generation": 2})
                self.execute("UPDATE envelopes SET raw_json=? WHERE message_id=?", (MessageEnvelope.from_message_out(changed).raw_json, changed["id"]))
            finally:
                release.set()
            records = work.result(4)
        self.assertEqual(len(records), 502)
        self.assertEqual(self.adapter.decode_message(records[uuid.UUID(payloads[-1]["id"])]).to_message_out()["future_metadata"], {"generation": 1})
        self.assertEqual(self.p2.get_message(payloads[-1]["id"]).to_message_out()["future_metadata"], {"generation": 2})
        self.assertEqual(self.adapter.get_messages_by_ids(self.owner, []), {})

    def test_concurrent_imports_are_idempotent_and_share_no_connections(self):
        record = self.record()
        with ThreadPoolExecutor(max_workers=2) as pool:
            futures = [pool.submit(self.adapter.import_messages_atomic, self.owner, [record]) for _ in range(2)]
            results = [future.result(5) for future in futures]
        self.assertEqual(sorted((result.inserted, result.skipped) for result in results), [(0, 1), (1, 0)])
        self.assertEqual(len(self.adapter.snapshot_messages(self.owner)), 1)
