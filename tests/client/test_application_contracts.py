import json
import subprocess
import sys
import unittest
from dataclasses import FrozenInstanceError, asdict, replace
from pathlib import Path

from client.application.context import ApplicationContractError, ContextStamp, LoginContext
from client.application.events import (
    ApplicationEvent,
    ConnectionChanged,
    ConnectionState,
    FailureCode,
    FrameReceived,
    MessageStored,
    OperationFailed,
)
from client.application.identity import DeviceIdentity
from client.application.ports import EventSink, IdentityProvider, MessageStore, Transport
from client.domain.context import AccountScope, normalize_uuid
from client.domain.messages import MessageEnvelope
from client.storage import LocalDatabase, MessageRepository
from tests.client.test_messages import ALICE, BOB, message_out

SERVER = "https://chat.example.test/api"
DEVICE = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
OTHER_DEVICE = "ffffffff-ffff-4fff-8fff-ffffffffffff"


class FakeTransport:
    def __init__(self, frames: list[str]):
        self.frames = list(frames)
        self.context: LoginContext | None = None
        self.sent: list[str] = []

    async def connect(self, context: LoginContext) -> None:
        self.context = context

    async def send_frame(self, raw_frame: str) -> None:
        self.sent.append(raw_frame)

    async def receive_frame(self) -> FrameReceived:
        return FrameReceived(self.context.stamp, self.frames.pop(0))

    async def close(self) -> None:
        self.context = None


class FakeMessageStore:
    def __init__(self, scope: AccountScope):
        self.scope = scope
        self.messages: dict[str, MessageEnvelope] = {}

    def save_message(self, message: MessageEnvelope) -> MessageEnvelope:
        message.peer_for(self.scope.account_id)
        self.messages[message.id] = message
        return message

    def get_message(self, message_id: str) -> MessageEnvelope | None:
        return self.messages.get(normalize_uuid(message_id))


class FakeIdentityProvider:
    def __init__(self, identity: DeviceIdentity):
        self.identity = identity

    async def load_identity(self, scope: AccountScope) -> DeviceIdentity | None:
        return self.identity if self.identity.scope == scope else None


class FakeEventSink:
    def __init__(self):
        self.events: list[ApplicationEvent] = []

    def publish(self, event: ApplicationEvent) -> None:
        self.events.append(event)


class LoginContextTests(unittest.TestCase):
    def setUp(self):
        self.scope = AccountScope(SERVER, ALICE)

    def test_context_keeps_the_exact_shared_scope_and_excludes_token_from_stamp(self):
        context = LoginContext(self.scope, "private-token", device_id=DEVICE.upper())
        self.assertIs(context.scope, self.scope)
        self.assertIs(context.stamp.scope, self.scope)
        self.assertIs(type(context.scope), AccountScope)
        self.assertEqual(context.device_id, DEVICE)
        self.assertNotIn("private-token", repr(context))
        self.assertNotIn("access_token", asdict(context.stamp))
        self.assertNotIn("session_id", asdict(context.stamp))

    def test_fresh_login_rejects_prior_results_even_for_the_same_account(self):
        old = LoginContext(self.scope, "old-token")
        current = LoginContext(self.scope, "new-token")
        self.assertNotEqual(old.login_id, current.login_id)
        self.assertTrue(current.accepts(current.stamp))
        self.assertFalse(current.accepts(old.stamp))

    def test_server_account_and_device_changes_invalidate_event_origin(self):
        context = LoginContext(self.scope, "token", device_id=DEVICE)
        origins = (
            replace(context.stamp, scope=AccountScope("https://other.example.test/api", ALICE)),
            replace(context.stamp, scope=AccountScope(SERVER, BOB)),
            replace(context.stamp, device_id=OTHER_DEVICE),
            replace(context.stamp, device_id=None),
        )
        for origin in origins:
            with self.subTest(origin=origin):
                self.assertFalse(context.accepts(origin))

    def test_device_binding_preserves_login_generation_but_changes_event_origin(self):
        initial = LoginContext(self.scope, "token")
        bound = replace(initial, device_id=DEVICE)
        self.assertEqual(bound.login_id, initial.login_id)
        self.assertFalse(bound.accepts(initial.stamp))
        self.assertTrue(bound.accepts(bound.stamp))
        with self.assertRaises(FrozenInstanceError):
            bound.device_id = OTHER_DEVICE

    def test_invalid_tokens_do_not_appear_in_diagnostics(self):
        for token in ("", "private token", "private-token\r\nheader", b"private-token"):
            with self.subTest(token=token), self.assertRaises(ApplicationContractError) as caught:
                LoginContext(self.scope, token)
            self.assertNotIn("private", str(caught.exception))

    def test_invalid_context_identifiers_are_rejected_without_values(self):
        for overrides in ({"login_id": "private-invalid-id"}, {"device_id": "private-invalid-device"}):
            with self.subTest(overrides=overrides), self.assertRaises(ApplicationContractError) as caught:
                LoginContext(self.scope, "token", **overrides)
            self.assertNotIn("private", str(caught.exception))
        with self.assertRaises(ApplicationContractError):
            LoginContext({"server_url": SERVER, "account_id": ALICE}, "token")


class IdentityAndEventTests(unittest.TestCase):
    def setUp(self):
        self.context = LoginContext(AccountScope(SERVER, ALICE), "private-token", device_id=DEVICE)

    def test_identity_is_scoped_metadata_with_opaque_key_references(self):
        identity = DeviceIdentity(self.context.scope, DEVICE.upper(), "private-exchange-ref", "private-signing-ref")
        self.assertEqual(identity.device_id, DEVICE)
        self.assertIs(identity.scope, self.context.scope)
        self.assertNotIn("private", repr(identity))
        self.assertNotIn("private_key", asdict(identity))

    def test_invalid_identity_does_not_echo_key_reference_or_device_values(self):
        for device, exchange, signing in (
            ("private-device", "ref-x", "ref-e"),
            (DEVICE, "", "ref-e"),
            (DEVICE, b"private-key-bytes", "ref-e"),
            (DEVICE, "ref-x", "private-ref\nwith-controls"),
        ):
            with self.subTest(device=device), self.assertRaises(ApplicationContractError) as caught:
                DeviceIdentity(self.context.scope, device, exchange, signing)
            self.assertNotIn("private", str(caught.exception))

    def test_events_have_no_login_token_and_hide_raw_payloads(self):
        stamp = self.context.stamp
        events = (
            ConnectionChanged(stamp, ConnectionState.CONNECTED),
            FrameReceived(stamp, "private-chat-and-key-data"),
            MessageStored(stamp, message_out()["id"].upper()),
            OperationFailed(stamp, FailureCode.STORAGE_FAILED),
        )
        for event in events:
            with self.subTest(event=event):
                self.assertTrue(self.context.accepts(event.context))
                self.assertNotIn("private", repr(event))
                self.assertNotIn("access_token", asdict(event)["context"])
        self.assertEqual(events[2].message_id, message_out()["id"])

    def test_events_require_a_credential_free_stamp_instead_of_login_context(self):
        with self.assertRaises(ApplicationContractError):
            FrameReceived(self.context, "raw-frame")

    def test_events_reject_freeform_failure_details_and_invalid_data(self):
        for factory in (
            lambda: ConnectionChanged(self.context.stamp, "connected"),
            lambda: OperationFailed(self.context.stamp, "private exception details"),
            lambda: FrameReceived(self.context.stamp, {"token": "private-token"}),
            lambda: MessageStored(self.context.stamp, "private-message-id"),
        ):
            with self.assertRaises(ApplicationContractError) as caught:
                factory()
            self.assertNotIn("private", str(caught.exception))


class ApplicationPortTests(unittest.IsolatedAsyncioTestCase):
    async def test_test_substitutes_drive_receive_store_and_event_flow(self):
        scope = AccountScope(SERVER, ALICE)
        login = LoginContext(scope, "private-token")
        identity = DeviceIdentity(scope, DEVICE, "ref-x", "ref-e")
        provider: IdentityProvider = FakeIdentityProvider(identity)
        loaded = await provider.load_identity(scope)
        context = replace(login, device_id=loaded.device_id)
        payload = message_out(sender_id=BOB, recipient_id=ALICE)
        raw = json.dumps(payload)
        transport: Transport = FakeTransport([raw])
        store: MessageStore = FakeMessageStore(scope)
        sink: EventSink = FakeEventSink()
        for substitute, contract in (
            (provider, IdentityProvider), (transport, Transport), (store, MessageStore), (sink, EventSink),
        ):
            self.assertIsInstance(substitute, contract)

        await transport.connect(context)
        sink.publish(ConnectionChanged(context.stamp, ConnectionState.CONNECTED))
        incoming = await transport.receive_frame()
        self.assertTrue(context.accepts(incoming.context))
        # This is opaque local persistence, not a cryptographic verification flow.
        envelope = MessageEnvelope.from_message_out(json.loads(incoming.raw_frame))
        saved = store.save_message(envelope)
        sink.publish(MessageStored(incoming.context, saved.id))
        await transport.send_frame(raw)
        await transport.close()

        self.assertEqual(store.get_message(saved.id).to_message_out(), payload)
        self.assertIsInstance(sink.events[-1], MessageStored)
        self.assertEqual(transport.sent, [raw])
        self.assertIsNone(transport.context)
        self.assertIsNone(await provider.load_identity(AccountScope(SERVER, BOB)))

    async def test_delayed_transport_callback_keeps_its_original_login_stamp(self):
        scope = AccountScope(SERVER, ALICE)
        first = LoginContext(scope, "first-token", device_id=DEVICE)
        replacement = LoginContext(scope, "second-token", device_id=DEVICE)
        transport: Transport = FakeTransport(["late-frame"])
        await transport.connect(first)
        delayed = await transport.receive_frame()
        self.assertTrue(first.accepts(delayed.context))
        self.assertFalse(replacement.accepts(delayed.context))
        await transport.close()

    async def test_existing_repository_already_satisfies_message_store_contract(self):
        # Constructors and structural checks must not open or initialize a DB.
        repository = MessageRepository(LocalDatabase(Path("unused.sqlite3")), AccountScope(SERVER, ALICE))
        self.assertIsInstance(repository, MessageStore)


class ContractImportTests(unittest.TestCase):
    def test_contracts_import_without_other_members_modules_or_external_packages(self):
        code = """
import sys
from client.application import context, identity, events, ports
for prefix in ('server', 'app', 'client.protocol', 'client.crypto', 'client.security',
               'client.device', 'client.recovery', 'cryptography'):
    assert not any(name == prefix or name.startswith(prefix + '.') for name in sys.modules), prefix
"""
        result = subprocess.run(
            [sys.executable, "-B", "-c", code],
            cwd=Path(__file__).resolve().parents[2],
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
