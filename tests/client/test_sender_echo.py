import base64
import json
import tempfile
import unittest
import uuid
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from client.domain.echo import EchoStatus
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository
from client.storage.outbox import OutboxRepository, OutboxState, OutboxStorageError
from tests.client import test_outbox as fixtures
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, OTHER_SESSION
from client.application.context import LoginContext
from client.domain.context import AccountScope
from tests.client.test_schema_v2 import SERVER


def echo(frame, *, server_id=None, created_at="2026-12-16T12:00:00.123456+08:00", **changes):
    data = json.loads(frame.raw_frame)["data"]
    data.update(type="message", sender_id=frame.context.scope.account_id, sender_device_id=frame.context.device_id,
                id=server_id or str(uuid.uuid4()), created_at=created_at)
    data.update(changes)
    return json.dumps({"v": 1, "type": "message", "data": data}, ensure_ascii=False, indent=3)


class SenderEchoRepositoryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-echo-repo-")
        self.addCleanup(temporary.cleanup)
        self.database = LocalDatabase(Path(temporary.name) / "echo.sqlite3")
        self.context = LoginContext(AccountScope(SERVER, ALICE), "fixture-token", device_id=DEVICE).stamp
        fixtures.seed(self.database, self.context)
        self.repository = OutboxRepository(self.database, self.context.scope)
        self.local_id, self.server_id = str(uuid.uuid4()), str(uuid.uuid4())
        self.frame = fixtures.prepared(self.context, sequence=2**64 - 1)
        self.repository.enqueue(self.local_id, self.frame)
        self.repository.claim(self.local_id, DEVICE)
        self.raw = echo(self.frame, server_id=self.server_id)

    def execute(self, statement, args=()):
        with closing(self.database.connect()) as connection:
            with connection:
                return connection.execute(statement, args).fetchall()

    def accept(self, raw=None):
        return self.repository.confirm_echo(DEVICE, raw if raw is not None else self.raw)

    def test_complete_match_saves_envelope_server_metadata_and_outbox_in_one_commit(self):
        receipt = self.accept()
        self.assertEqual((receipt.status, receipt.local_id, receipt.server_message_id),
                         (EchoStatus.CONFIRMED, self.local_id, self.server_id))
        row = self.repository.get(self.local_id, DEVICE)
        self.assertEqual((row.state, row.server_message_id, row.attempt_count), (OutboxState.STORED, self.server_id, 1))
        self.assertEqual(row.frame_json, self.frame.raw_frame)
        envelope = MessageRepository(self.database, self.context.scope).get_message(self.server_id)
        self.assertEqual(envelope.to_message_out(), json.loads(self.raw)["data"])
        state = self.execute("SELECT verification_state, decryption_state, is_read FROM message_states")[0]
        self.assertEqual(tuple(state), ("pending", "pending", 0))
        self.assertEqual(self.execute("PRAGMA foreign_key_check"), [])

    def test_duplicate_echo_does_not_reset_read_crypto_state_attempts_or_archived_time(self):
        self.accept()
        self.execute("UPDATE message_states SET verification_state='verified', decryption_state='decrypted', is_read=1")
        before = self.execute("SELECT * FROM outbox")[0]
        equivalent = echo(self.frame, server_id=self.server_id, created_at="2026-12-16T04:00:00.123456Z")
        self.assertEqual(self.accept(equivalent).status, EchoStatus.DUPLICATE)
        self.assertEqual(tuple(self.execute("SELECT * FROM outbox")[0]), tuple(before))
        self.assertEqual(tuple(self.execute("SELECT verification_state, decryption_state, is_read FROM message_states")[0]),
                         ("verified", "decrypted", 1))
        envelope = MessageRepository(self.database, self.context.scope).get_message(self.server_id)
        self.assertEqual(envelope.to_message_out()["created_at"], "2026-12-16T12:00:00.123456+08:00")

    def test_payload_or_peer_header_mismatch_cannot_confirm_or_create_history(self):
        for changes in ({"recipient_id": ALICE}, {"ciphertext": base64.b64encode(bytes([1]) * 16).decode()},
                         {"nonce": base64.b64encode(bytes([1]) * 12).decode()},
                         {"signature": base64.b64encode(bytes([1]) * 64).decode()}):
            with self.subTest(field=next(iter(changes))):
                self.assertEqual(self.accept(echo(self.frame, **changes)).status, EchoStatus.MISMATCH)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).state, OutboxState.SENDING)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 0)

    def test_other_sequence_session_or_recipient_device_cannot_match_original_slot(self):
        for changes in ({"sequence": 1}, {"session_id": OTHER_SESSION}, {"recipient_device_id": DEVICE}):
            self.assertEqual(self.accept(echo(self.frame, **changes)).status, EchoStatus.NOT_FOUND)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).state, OutboxState.SENDING)

    def test_other_device_broadcast_and_foreign_incoming_are_filtered_without_opening_db(self):
        raws = [echo(self.frame, sender_device_id=PEER_DEVICE),
                echo(self.frame, sender_id=BOB, sender_device_id=PEER_DEVICE),
                echo(self.frame, sender_device_id=PEER_DEVICE, nonce="bad irrelevant payload")]
        with patch.object(LocalDatabase, "connect", side_effect=AssertionError("irrelevant frame accessed DB")):
            for raw in raws:
                self.assertEqual(self.accept(raw).status, EchoStatus.IGNORED)

    def test_same_account_other_device_addressed_to_local_device_remains_incoming(self):
        raw = echo(self.frame, sender_device_id=PEER_DEVICE, recipient_id=ALICE, recipient_device_id=DEVICE)
        with patch.object(LocalDatabase, "connect", side_effect=AssertionError("incoming frame accessed Echo DB")):
            self.assertEqual(self.accept(raw).status, EchoStatus.INCOMING)

    def test_ack_error_and_handshake_frames_never_establish_storage(self):
        for frame in ({"v": 1, "type": "key_exchange_ack", "data": {"session_id": self.frame.session_id, "payload_type": "confirmation"}},
                       {"v": 1, "type": "error", "code": "duplicate_sequence", "detail": "remote private detail"},
                       {"v": 1, "type": "key_exchange", "data": {}}):
            with patch.object(LocalDatabase, "connect", side_effect=AssertionError("control frame accessed DB")):
                self.assertEqual(self.accept(json.dumps(frame)).status, EchoStatus.NOT_MESSAGE)

    def test_malformed_metadata_fields_and_protocol_downgrades_are_rejected(self):
        frames = []
        for changes in ({"id": "bad id"}, {"created_at": "2026-12-16T00:00:00"}, {"version": 1}, {"sequence": True},
                         {"signature": "bad"}, {"nonce": "bad"}, {"plaintext": "must not persist"}):
            frames.append(echo(self.frame, **changes))
        missing = json.loads(self.raw)
        del missing["data"]["id"]
        frames += [json.dumps(missing), '{"v":1,"v":1,"type":"message","data":{}}', "invalid private text"]
        with patch.object(LocalDatabase, "connect", side_effect=AssertionError("invalid frame accessed DB")):
            for raw in frames:
                self.assertEqual(self.accept(raw).status, EchoStatus.INVALID)

    def test_late_echo_for_unknown_attempt_can_confirm_but_never_attempted_item_cannot(self):
        self.repository.mark_unknown(self.local_id, DEVICE, 1)
        self.assertEqual(self.accept().status, EchoStatus.CONFIRMED)
        next_id = str(uuid.uuid4())
        next_frame = fixtures.prepared(self.context, sequence=2)
        self.repository.enqueue(next_id, next_frame)
        self.assertEqual(self.accept(echo(next_frame)).status, EchoStatus.NOT_ATTEMPTED)
        self.assertEqual(self.repository.get(next_id, DEVICE).state, OutboxState.PENDING)

    def test_conflicting_server_id_or_timestamp_does_not_replace_confirmed_metadata(self):
        self.accept()
        self.assertEqual(self.accept(echo(self.frame)).status, EchoStatus.CONFLICT)
        self.assertEqual(self.accept(echo(self.frame, server_id=self.server_id, created_at="2026-12-17T00:00:00Z")).status,
                         EchoStatus.CONFLICT)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 1)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).server_message_id, self.server_id)

    def test_existing_identical_history_can_be_reused_without_resetting_read_state(self):
        MessageRepository(self.database, self.context.scope).save_message(json.loads(self.raw)["data"])
        self.execute("UPDATE message_states SET is_read=1")
        self.assertEqual(self.accept().status, EchoStatus.CONFIRMED)
        self.assertEqual(self.execute("SELECT is_read FROM message_states")[0][0], 1)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 1)

    def test_existing_server_id_with_conflicting_history_never_marks_outbox_stored(self):
        changed = json.loads(self.raw)["data"]
        changed["ciphertext"] = base64.b64encode(bytes([1]) * 16).decode()
        MessageRepository(self.database, self.context.scope).save_message(changed)
        self.assertEqual(self.accept().status, EchoStatus.CONFLICT)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).state, OutboxState.SENDING)
        self.assertEqual(MessageRepository(self.database, self.context.scope).get_message(self.server_id).to_message_out(), changed)

    def test_failure_updating_outbox_rolls_back_envelope_and_local_state_then_echo_can_retry(self):
        self.execute("CREATE TRIGGER reject_echo BEFORE UPDATE ON outbox BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(OutboxStorageError):
            self.accept()
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 0)
        self.assertEqual(self.execute("SELECT COUNT(*) FROM message_states")[0][0], 0)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).state, OutboxState.SENDING)
        self.execute("DROP TRIGGER reject_echo")
        self.assertEqual(self.accept().status, EchoStatus.CONFIRMED)

    def test_failure_saving_message_state_also_rolls_back_envelope_and_echo_confirmation(self):
        self.execute("CREATE TRIGGER reject_state BEFORE INSERT ON message_states BEGIN SELECT RAISE(ABORT,'fixture'); END")
        with self.assertRaises(OutboxStorageError):
            self.accept()
        self.assertEqual(self.execute("SELECT COUNT(*) FROM envelopes")[0][0], 0)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).server_message_id, None)

    def test_echo_does_not_match_across_server_account_or_sender_device(self):
        scopes = [AccountScope("https://other.example.test", ALICE), AccountScope(SERVER, BOB)]
        for scope in scopes:
            result = OutboxRepository(self.database, scope).confirm_echo(DEVICE, self.raw)
            self.assertIn(result.status, (EchoStatus.NOT_FOUND, EchoStatus.IGNORED))
        self.assertEqual(self.repository.confirm_echo(PEER_DEVICE, self.raw).status, EchoStatus.IGNORED)
        self.assertEqual(self.repository.get(self.local_id, DEVICE).state, OutboxState.SENDING)

    def test_confirmation_frees_device_gate_for_next_pending_item(self):
        next_id = str(uuid.uuid4())
        self.repository.enqueue(next_id, fixtures.prepared(self.context, sequence=2))
        self.assertIsNone(self.repository.claim(next_id, DEVICE))
        self.accept()
        self.assertEqual(self.repository.claim(next_id, DEVICE).state, OutboxState.SENDING)
