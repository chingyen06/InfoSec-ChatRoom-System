import json
import math
import unittest
from dataclasses import FrozenInstanceError

from client.domain import AccountScope, AccountScopeError, EnvelopeValidationError, MessageEnvelope

ALICE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
BOB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
CAROL = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"


def message_out(**overrides):
    payload = {
        "id": "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
        "type": "message",
        "version": 2,
        "sender_id": ALICE,
        "recipient_id": BOB,
        "sender_device_id": "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        "recipient_device_id": "ffffffff-ffff-4fff-8fff-ffffffffffff",
        "ciphertext": "opaque-ciphertext",
        "nonce": "opaque-nonce",
        "sequence": 2**64 - 1,
        "signature": "opaque-signature",
        "created_at": "2026-12-01T10:20:30.123456+08:00",
        "future_metadata": {"label": "測試", "nested": [None, True, {"value": 42}]},
        "extensions": {"future_metadata": "keep this nested value too"},
    }
    payload.update(overrides)
    return payload


class AccountScopeTests(unittest.TestCase):
    def test_canonical_server_and_account_aliases_have_the_same_scope(self):
        scope = AccountScope("HTTPS://CHAT.EXAMPLE.TEST:443/api/", ALICE.upper())
        self.assertEqual(scope, AccountScope("https://chat.example.test/api", ALICE))
        self.assertEqual(AccountScope("http://[::1]:80/", ALICE).server_url, "http://[::1]")

    def test_different_server_scheme_port_path_or_account_remains_distinct(self):
        original = AccountScope("https://chat.example.test/api", ALICE)
        for server, account in (
            ("http://chat.example.test/api", ALICE),
            ("https://chat.example.test:9443/api", ALICE),
            ("https://chat.example.test/other", ALICE),
            ("https://other.example.test/api", ALICE),
            ("https://chat.example.test/api", BOB),
        ):
            with self.subTest(server=server, account=account):
                self.assertNotEqual(original, AccountScope(server, account))
        with self.assertRaises(FrozenInstanceError):
            original.account_id = BOB

    def test_invalid_scope_does_not_echo_credentials_or_identifiers(self):
        for server, account in (
            ("https://user:private-password@example.test", ALICE),
            ("https://example.test?token=private-token", ALICE),
            ("https://example.test", "private-invalid-id"),
            ("file:///private-file", ALICE),
        ):
            with self.subTest(server=server), self.assertRaises(AccountScopeError) as caught:
                AccountScope(server, account)
            self.assertNotIn("private-", str(caught.exception))


class MessageEnvelopeTests(unittest.TestCase):
    def test_full_round_trip_preserves_fields_timestamps_and_unknown_metadata(self):
        payload = message_out(id=message_out()["id"].upper())
        envelope = MessageEnvelope.from_message_out(payload)
        self.assertEqual(envelope.to_message_out(), payload)
        self.assertEqual(MessageEnvelope(envelope.raw_json).to_message_out(), payload)
        self.assertEqual(envelope.id, payload["id"].lower())
        self.assertEqual(envelope.extensions(), {
            "future_metadata": payload["future_metadata"], "extensions": payload["extensions"],
        })

    def test_input_and_returned_metadata_do_not_mutate_the_snapshot(self):
        payload = message_out()
        envelope = MessageEnvelope.from_message_out(payload)
        original = json.loads(envelope.raw_json)
        payload["future_metadata"]["nested"].append("input changed")
        envelope.to_message_out()["future_metadata"]["nested"].append("output changed")
        envelope.extensions()["future_metadata"]["nested"].clear()
        self.assertEqual(envelope.to_message_out(), original)
        self.assertNotIn("opaque-ciphertext", repr(envelope))

    def test_legacy_nulls_handshake_and_unknown_future_version_are_preserved(self):
        for overrides in (
            {"version": 1, "sender_device_id": None, "recipient_device_id": None,
             "nonce": None, "sequence": None, "signature": None},
            {"type": "key_exchange", "nonce": None},
            {"type": "future_type", "version": 3},
        ):
            with self.subTest(overrides=overrides):
                payload = message_out(**overrides)
                self.assertEqual(MessageEnvelope.from_message_out(payload).to_message_out(), payload)

    def test_ownership_handles_incoming_outgoing_and_self_messages(self):
        envelope = MessageEnvelope.from_message_out(message_out())
        self.assertEqual(envelope.peer_for(ALICE), BOB)
        self.assertEqual(envelope.peer_for(BOB), ALICE)
        with self.assertRaises(AccountScopeError):
            envelope.peer_for(CAROL)
        self.assertEqual(MessageEnvelope.from_message_out(message_out(recipient_id=ALICE)).peer_for(ALICE), ALICE)

    def test_missing_fields_and_invalid_known_values_are_rejected(self):
        payload = message_out()
        for key in payload.keys() - {"future_metadata", "extensions"}:
            incomplete = {name: value for name, value in payload.items() if name != key}
            with self.subTest(missing=key), self.assertRaises(EnvelopeValidationError):
                MessageEnvelope.from_message_out(incomplete)
        for overrides in (
            {"id": "private-invalid-id"}, {"sender_device_id": "private-device"},
            {"sequence": True}, {"sequence": 0}, {"sequence": 2**64},
            {"sequence": "18446744073709551615"}, {"version": True}, {"version": 2**63},
            {"ciphertext": 1}, {"signature": False},
            {"created_at": "2026-12-01T10:20:30"}, {"created_at": "private-invalid-time"},
        ):
            with self.subTest(overrides=overrides), self.assertRaises(EnvelopeValidationError) as caught:
                MessageEnvelope.from_message_out(message_out(**overrides))
            self.assertNotIn("private-", str(caught.exception))

    def test_unknown_fields_must_be_losslessly_representable_json(self):
        for metadata in ({1: "numeric key"}, ("tuple",), b"bytes", math.nan, math.inf):
            with self.subTest(metadata=metadata), self.assertRaises(EnvelopeValidationError):
                MessageEnvelope.from_message_out(message_out(future_metadata=metadata))
        circular = []
        circular.append(circular)
        with self.assertRaises(EnvelopeValidationError):
            MessageEnvelope.from_message_out(message_out(future_metadata=circular))

    def test_duplicate_json_object_keys_are_not_silently_lost(self):
        raw = json.dumps(message_out())
        duplicate = raw[:-1] + ', "sequence": 2}'
        with self.assertRaises(EnvelopeValidationError):
            MessageEnvelope(duplicate)

    def test_comparison_normalizes_uuid_and_timestamp_spelling(self):
        original = MessageEnvelope.from_message_out(message_out())
        equivalent = message_out(created_at="2026-12-01T02:20:30.123456Z")
        for name in ("id", "sender_id", "recipient_id", "sender_device_id", "recipient_device_id"):
            equivalent[name] = equivalent[name].upper()
        self.assertEqual(original.differing_fields(MessageEnvelope.from_message_out(equivalent)), ())

    def test_comparison_checks_every_known_field(self):
        original = MessageEnvelope.from_message_out(message_out())
        replacements = {
            "id": CAROL, "type": "key_exchange", "version": 3,
            "sender_id": BOB, "recipient_id": ALICE, "sender_device_id": None,
            "recipient_device_id": None, "ciphertext": "changed", "nonce": None,
            "sequence": 1, "signature": None, "created_at": "2026-12-01T02:20:31.123456Z",
        }
        for name, value in replacements.items():
            with self.subTest(field=name):
                changed = MessageEnvelope.from_message_out(message_out(**{name: value}))
                self.assertEqual(original.differing_fields(changed), (name,))
                self.assertEqual(changed.differing_fields(original), (name,))

    def test_comparison_preserves_unknown_json_types_and_missing_values(self):
        for first, second in ((1, True), (1, 1.0), ({"x": 1}, {"x": True}), ([1], [True])):
            with self.subTest(first=first, second=second):
                left = MessageEnvelope.from_message_out(message_out(future_metadata=first))
                right = MessageEnvelope.from_message_out(message_out(future_metadata=second))
                self.assertEqual(left.differing_fields(right), ("extensions",))
        left = message_out()
        del left["future_metadata"]
        self.assertEqual(
            MessageEnvelope.from_message_out(left).differing_fields(
                MessageEnvelope.from_message_out(message_out(future_metadata=None)),
            ),
            ("extensions",),
        )
