import json
import tempfile
import threading
import unittest
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path

from client.application.context import ApplicationContractError, LoginContext
from client.application.messaging_events import EncryptedFramePrepared
from client.domain.context import AccountScope
from client.integrations.outbox_frames import inspect_prepared
from client.protocol.envelope import AuthenticatedHeader, SecureMessageEnvelope
from client.storage.database import LocalDatabase
from client.storage.devices import DeviceRepository
from client.storage.messages import MessageRepository
from client.storage.outbox import OutboxConflictError, OutboxRepository, OutboxState, OutboxStorageError
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER, SESSION, OTHER_SESSION


def prepared(context, *, sequence=1, session=SESSION, peer=BOB, recipient=PEER_DEVICE):
    """Structurally valid opaque fixture; crypto integration is tested separately."""
    envelope = SecureMessageEnvelope(AuthenticatedHeader(session, context.scope.account_id, context.device_id,
                                                         peer, recipient, sequence), bytes(12), bytes(16), bytes(64))
    return EncryptedFramePrepared(context, session, peer, recipient,
                                   json.dumps(envelope.to_send_frame(), ensure_ascii=False, indent=2))


def seed(database, context, username="alice"):
    MessageRepository(database, context.scope).save_account(username)
    DeviceRepository(database, context.scope).save_current(context.device_id, "fixture", "fixture-public-x", "fixture-public-e",
                                                          "fixture-reference-x", "fixture-reference-e")


class OutboxRepositoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-outbox-repo-")
        self.addCleanup(temporary.cleanup)
        self.database = LocalDatabase(Path(temporary.name) / "outbox.sqlite3")
        self.context = LoginContext(AccountScope(SERVER, ALICE), "fixture-token", device_id=DEVICE).stamp
        self.repository = OutboxRepository(self.database, self.context.scope)
        seed(self.database, self.context)
        self.local_id = str(uuid.uuid4())
        self.frame = prepared(self.context)

    def execute(self, statement, args=()):
        with closing(self.database.connect()) as connection:
            with connection:
                return connection.execute(statement, args).fetchall()

    def test_exact_frame_and_uint64_survive_reopen_without_plaintext_or_keys(self):
        frame = prepared(self.context, sequence=2**64 - 1)
        saved = self.repository.enqueue(self.local_id, frame)
        reopened = OutboxRepository(LocalDatabase(self.database.path), self.context.scope).get(self.local_id, DEVICE)
        self.assertEqual((reopened.frame_json, reopened.sequence, reopened.state), (frame.raw_frame, 2**64 - 1, OutboxState.PENDING))
        self.assertEqual(saved, reopened)
        self.assertNotIn("ciphertext", repr(reopened))
        row = self.execute("SELECT sequence, typeof(sequence), created_at_us, attempt_count FROM outbox")[0]
        self.assertEqual(tuple(row[:2]), (str(2**64 - 1), "text"))
        self.assertIsInstance(row[2], int)
        self.assertEqual(row[3], 0)

    def test_same_id_same_exact_frame_is_idempotent_but_different_content_conflicts(self):
        first = self.repository.enqueue(self.local_id, self.frame)
        self.assertEqual(self.repository.enqueue(self.local_id, self.frame), first)
        changed = prepared(self.context, sequence=2)
        with self.assertRaises(OutboxConflictError):
            self.repository.enqueue(self.local_id, changed)
        self.assertEqual(self.repository.get(self.local_id, DEVICE), first)

    def test_device_session_sequence_tuple_cannot_gain_another_local_id(self):
        self.repository.enqueue(self.local_id, self.frame)
        with self.assertRaises(OutboxConflictError):
            self.repository.enqueue(str(uuid.uuid4()), self.frame)
        different_session = prepared(self.context, session=OTHER_SESSION)
        self.repository.enqueue(str(uuid.uuid4()), different_session)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM outbox")[0][0], 2)

    def test_scope_and_sender_device_isolation_apply_to_every_write(self):
        self.repository.enqueue(self.local_id, self.frame)
        for scope, device, username in ((AccountScope(SERVER, BOB), DEVICE, "bob"),
                                         (AccountScope("https://other.example.test", ALICE), DEVICE, "alice"),
                                         (self.context.scope, PEER_DEVICE, "alice")):
            context = replace(self.context, scope=scope, device_id=device)
            seed(self.database, context, username)
            repo = OutboxRepository(self.database, scope)
            self.assertIsNone(repo.get(self.local_id, device))
            self.assertIsNone(repo.claim(self.local_id, device))
            self.assertIsNone(repo.mark_unknown(self.local_id, device, 1))
            self.assertEqual(repo.recover_interrupted(device), 0)
            with self.assertRaises(ApplicationContractError):
                self.repository.get(self.local_id, DEVICE).prepared_for(context)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).state, OutboxState.PENDING)

    def test_claim_serializes_concurrent_connections_and_persists_attempt_before_send(self):
        self.repository.enqueue(self.local_id, self.frame)
        gate = threading.Barrier(2)

        def claim():
            gate.wait(2)
            return OutboxRepository(LocalDatabase(self.database.path), self.context.scope).claim(self.local_id, DEVICE)

        with ThreadPoolExecutor(max_workers=2) as executor:
            results = list(executor.map(lambda _: claim(), range(2)))
        self.assertEqual(sum(result is not None for result in results), 1)
        row = self.repository.get(self.local_id, DEVICE)
        self.assertEqual((row.state, row.attempt_count), (OutboxState.SENDING, 1))

    def test_unconfirmed_attempt_blocks_other_peers_until_matched_or_resolved(self):
        self.repository.enqueue(self.local_id, self.frame)
        second_id = str(uuid.uuid4())
        self.repository.enqueue(second_id, prepared(self.context, sequence=2, peer=ALICE))
        self.repository.claim(self.local_id, DEVICE)
        self.assertIsNone(self.repository.claim(second_id, DEVICE))
        self.repository.mark_unknown(self.local_id, DEVICE, 1)
        self.assertIsNone(self.repository.claim(second_id, DEVICE))
        self.assertEqual(self.repository.claim(self.local_id, DEVICE).attempt_count, 2)

    def test_old_failure_callback_cannot_overwrite_a_new_attempt_or_terminal_state(self):
        self.repository.enqueue(self.local_id, self.frame)
        self.repository.claim(self.local_id, DEVICE)
        self.repository.mark_unknown(self.local_id, DEVICE, 1)
        self.repository.claim(self.local_id, DEVICE)
        self.repository.mark_unknown(self.local_id, DEVICE, 1)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).state, OutboxState.SENDING)
        self.execute("UPDATE outbox SET state='stored' WHERE local_id=?", (self.local_id,))
        row = self.repository.mark_unknown(self.local_id, DEVICE, 2)
        self.assertEqual(row.state, OutboxState.STORED)
        self.assertEqual(self.repository.recover_interrupted(DEVICE), 0)

    def test_explicit_restart_recovery_marks_interrupted_without_modifying_original_frame(self):
        self.repository.enqueue(self.local_id, self.frame)
        self.repository.claim(self.local_id, DEVICE)
        self.assertEqual(self.repository.recover_interrupted(DEVICE), 1)
        self.assertEqual(self.repository.recover_interrupted(DEVICE), 0)
        row = self.repository.get(self.local_id, DEVICE)
        self.assertEqual((row.state, row.last_error_code, row.attempt_count), (OutboxState.UNKNOWN, "interrupted", 1))
        self.assertEqual(row.frame_json, self.frame.raw_frame)

    def test_insert_failure_rolls_back_conversation_and_claim_failure_rolls_back_attempt(self):
        self.execute("CREATE TRIGGER reject_outbox BEFORE INSERT ON outbox BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(OutboxStorageError):
            self.repository.enqueue(self.local_id, self.frame)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM conversations")[0][0], 0)
        self.execute("DROP TRIGGER reject_outbox")
        self.repository.enqueue(self.local_id, self.frame)
        self.execute("CREATE TRIGGER reject_claim BEFORE UPDATE ON outbox BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(OutboxStorageError):
            self.repository.claim(self.local_id, DEVICE)
        row = self.repository.get(self.local_id, DEVICE)
        self.assertEqual((row.state, row.attempt_count), (OutboxState.PENDING, 0))

    def test_missing_or_revoked_local_device_cannot_enqueue_or_claim(self):
        self.execute("UPDATE local_devices SET status='revoked'")
        with self.assertRaises(OutboxStorageError):
            self.repository.enqueue(self.local_id, self.frame)
        self.execute("UPDATE local_devices SET status='active'")
        self.repository.enqueue(self.local_id, self.frame)
        self.execute("UPDATE local_devices SET status='revoked'")
        with self.assertRaises(OutboxStorageError):
            self.repository.claim(self.local_id, DEVICE)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).attempt_count, 0)

    def test_tampered_metadata_or_archived_frame_is_rejected_before_claim(self):
        self.repository.enqueue(self.local_id, self.frame)
        self.execute("UPDATE outbox SET sequence='2'")
        with self.assertRaises(OutboxStorageError):
            self.repository.claim(self.local_id, DEVICE)
        self.execute("UPDATE outbox SET sequence='1', frame_json='malformed private text'")
        with self.assertRaises(OutboxStorageError) as caught:
            self.repository.get(self.local_id, DEVICE)
        self.assertNotIn("private", str(caught.exception))

    def test_invalid_or_mismatched_prepared_frames_never_enter_outbox(self):
        base = json.loads(self.frame.raw_frame)
        changes = []
        for key, value in (("version", 1), ("sequence", True), ("nonce", "bad"), ("signature", "bad")):
            changed = json.loads(self.frame.raw_frame)
            changed["data"][key] = value
            changes.append(replace(self.frame, raw_frame=json.dumps(changed)))
        base["data"]["plaintext"] = "must not persist"
        changes += [replace(self.frame, raw_frame=json.dumps(base)), replace(self.frame, session_id=OTHER_SESSION),
                    replace(self.frame, raw_frame='{"v":1,"v":1,"type":"message","data":{}}')]
        for frame in changes:
            with self.subTest(frame=type(frame).__name__):
                with self.assertRaises(ApplicationContractError):
                    self.repository.enqueue(str(uuid.uuid4()), frame)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM outbox")[0][0], 0)


if __name__ == "__main__":
    unittest.main()
