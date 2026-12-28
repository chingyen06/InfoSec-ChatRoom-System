import asyncio
import json
import threading
import unittest
from dataclasses import asdict, replace
from types import SimpleNamespace

from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError, LoginContext
from client.application.events import ApplicationEvent, FailureCode, FrameReceived, MessageStored, OperationFailed
from client.application.messaging_events import (
    EncryptedFramePrepared, HandshakeProgress, MessageReference, PlaintextReceived, RemoteNotice, SenderEchoReceived,
)
from client.domain.context import AccountScope
from client.integrations.messaging import MessagingBridge, MessagingBridgeError
from client.protocol.envelope import AuthenticatedHeader
from client.protocol.errors import ReplayRejectedError
from client.protocol.frame_dispatcher import ErrorReference, TransportNotice, UnverifiedMessage
from client.protocol.handshake_orchestrator import HandshakeAction
from client.protocol.messaging_adapter import AuthenticatedMessage, SenderEcho
from client.protocol.session import SessionRole, SessionState
from client.protocol.session_manager import SessionInfo
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER, SESSION


class Sink:
    def __init__(self):
        self.events = []
        self.threads = []

    def publish(self, event):
        self.threads.append(threading.get_ident())
        self.events.append(event)


class FakeAdapter:
    """Only public methods; no manager, key, dispatcher or handshake internals."""

    def __init__(self):
        self.info = SessionInfo(SESSION, ALICE, DEVICE, BOB, PEER_DEVICE,
                                SessionRole.INITIATOR, SessionState.NEGOTIATING, 0, 0)
        self.frame = {"v": 1, "type": "message", "data": {
            "session_id": SESSION, "recipient_id": BOB, "recipient_device_id": PEER_DEVICE,
            "sequence": 2**64 - 1, "ciphertext": "opaque-ciphertext", "signature": "opaque-signature",
        }}
        self.action = HandshakeAction(self.info, {"v": 1, "type": "key_exchange", "data": {"opaque": "frame"}})
        self.result = TransportNotice("error", code="device_offline")
        self.calls = []
        self.error = None
        self.started = threading.Event()
        self.release = None
        self.close_count = 0

    def record(self, name, *args):
        self.calls.append((name, args, threading.get_ident()))
        if self.error is not None:
            raise self.error

    def start_handshake(self, **peer):
        self.record("start_handshake", peer)
        return self.action

    def receive_frame(self, raw):
        self.record("receive_frame", raw)
        self.started.set()
        if self.release is not None and not self.release.wait(3):
            raise TimeoutError("Fake adapter was not released")
        return self.result

    def encrypt_for_peer(self, **kwargs):
        self.record("encrypt_for_peer", kwargs)
        return self.frame

    def get_session_info(self, session_id):
        self.record("get_session_info", session_id)
        return self.info

    def abort_handshake(self, session_id):
        self.record("abort_handshake", session_id)
        return True

    def close_session(self, session_id):
        self.record("close_session", session_id)

    def invalidate_peer(self, device):
        self.record("invalidate_peer", device)
        return 2

    def close_peer(self, device):
        self.record("close_peer", device)
        return 3

    def cleanup_inactive(self):
        self.record("cleanup_inactive")
        return 4

    def close(self):
        self.close_count += 1
        return 1


class MessagingBridgeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.login = LoginContext(AccountScope(SERVER, ALICE), "private-token", device_id=DEVICE)
        self.current = True
        self.sink, self.adapter = Sink(), FakeAdapter()
        self.bridge = MessagingBridge(self.login.stamp, self.adapter, is_current=lambda origin: self.current, event_sink=self.sink)
        self.loop_errors = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, error: self.loop_errors.append(error))

    async def asyncTearDown(self):
        if self.adapter.release is not None:
            self.adapter.release.set()
        await self.bridge.close()
        await asyncio.sleep(0)
        self.assertEqual(self.loop_errors, [])

    def received(self, raw="opaque-unverified-frame"):
        return FrameReceived(self.login.stamp, raw)

    async def test_handshake_result_is_a_detached_application_event(self):
        event = await self.bridge.start_handshake(peer_user_id=BOB.upper(), peer_device_id=PEER_DEVICE.upper())
        self.assertIsInstance(event, HandshakeProgress)
        self.assertIsInstance(event, ApplicationEvent)
        self.assertIs(self.sink.events[-1], event)
        self.assertEqual(event.context, self.login.stamp)
        self.assertEqual(event.session.state, "negotiating")
        original = json.loads(event.outgoing_frame)
        self.adapter.action.outgoing_frame["data"]["opaque"] = "changed"
        self.assertEqual(json.loads(event.outgoing_frame), original)
        self.assertNotIn("access_token", asdict(event)["context"])
        self.assertNotIn("private", repr(event))

    async def test_incoming_handshake_with_no_outgoing_frame_is_preserved(self):
        self.adapter.result = HandshakeAction(replace(self.adapter.info, state=SessionState.ACTIVE), None)
        event = await self.bridge.receive_frame(self.received())
        self.assertEqual((event.session.state, event.outgoing_frame), ("active", None))

    async def test_notices_are_untrusted_metadata_and_do_not_call_lifecycle_methods(self):
        for notice in (TransportNotice("key_exchange_ack", SESSION, "confirmation"),
                       TransportNotice("error", code="device_revoked")):
            with self.subTest(kind=notice.kind):
                self.adapter.result = notice
                event = await self.bridge.receive_frame(self.received())
                self.assertIsInstance(event, RemoteNotice)
                self.assertEqual((event.kind, event.code), (notice.kind, notice.code))
        self.assertEqual([name for name, _, _ in self.adapter.calls], ["receive_frame", "receive_frame"])

    async def test_error_notice_carries_the_message_reference(self):
        ref = ErrorReference("00000000-0000-4000-8000-000000000009", SESSION, 7)
        self.adapter.result = TransportNotice("error", code="device_revoked", ref=ref)
        event = await self.bridge.receive_frame(self.received())
        self.assertEqual(event.ref, MessageReference(ref.recipient_device_id, SESSION, 7))
        self.assertIsNone(event.session_id)

    async def test_sender_echo_retains_exact_raw_input_without_acknowledging_storage(self):
        header = AuthenticatedHeader(SESSION, ALICE, DEVICE, BOB, PEER_DEVICE, 1)
        self.adapter.result = SenderEcho(UnverifiedMessage(SimpleNamespace(header=header), "unsigned-id", "unsigned-time"))
        raw = b' {"opaque":"raw-sender-echo"} '
        event = await self.bridge.receive_frame(self.received(raw))
        self.assertIsInstance(event, SenderEchoReceived)
        self.assertEqual((event.raw_frame, event.unsigned_server_id, event.unsigned_created_at), (raw, "unsigned-id", "unsigned-time"))
        self.assertFalse(hasattr(event, "plaintext"))
        self.assertFalse(any(isinstance(item, MessageStored) for item in self.sink.events))

    async def test_authenticated_message_uses_application_header_and_hides_plaintext_repr(self):
        header = AuthenticatedHeader(SESSION, BOB, PEER_DEVICE, ALICE, DEVICE, 2**64 - 1)
        self.adapter.result = AuthenticatedMessage(header, b"private-plaintext", "unsigned-id", "unsigned-time")
        event = await self.bridge.receive_frame(self.received())
        self.assertIsInstance(event, PlaintextReceived)
        self.assertEqual(event.plaintext, b"private-plaintext")
        self.assertEqual(event.header.sequence, 2**64 - 1)
        self.assertIsNot(event.header, header)
        self.assertNotIn("private", repr(event) + repr(event.header))
        self.assertEqual(event.unsigned_created_at, "unsigned-time")

    async def test_encryption_only_prepares_an_immutable_original_frame(self):
        event = await self.bridge.encrypt_for_peer(peer_user_id=BOB, peer_device_id=PEER_DEVICE,
                                                  plaintext=b"private-plaintext", session_id=SESSION)
        self.assertIsInstance(event, EncryptedFramePrepared)
        original = json.loads(event.raw_frame)
        self.assertEqual(original["data"]["sequence"], 2**64 - 1)
        self.adapter.frame["data"]["sequence"] = 1
        self.assertEqual(json.loads(event.raw_frame), original)
        self.assertNotIn("private", event.raw_frame + repr(event))
        self.assertEqual([name for name, _, _ in self.adapter.calls], ["encrypt_for_peer", "get_session_info"])

    async def test_adapter_runs_off_loop_but_events_are_published_on_the_loop(self):
        loop_thread = threading.get_ident()
        await self.bridge.start_handshake(peer_user_id=BOB, peer_device_id=PEER_DEVICE)
        await self.bridge.receive_frame(self.received())
        self.assertEqual(len({thread for _, _, thread in self.adapter.calls}), 1)
        self.assertTrue(all(thread != loop_thread for _, _, thread in self.adapter.calls))
        self.assertTrue(all(thread == loop_thread for thread in self.sink.threads))

    async def test_protocol_failure_is_sanitized_and_does_not_retry_crypto(self):
        self.adapter.error = ReplayRejectedError("private-detail")
        with self.assertRaises(MessagingBridgeError) as caught:
            await self.bridge.receive_frame(self.received())
        self.assertEqual(caught.exception.kind, "protocol")
        self.assertNotIn("private", str(caught.exception))
        self.assertEqual(len(self.adapter.calls), 1)
        self.assertEqual(self.sink.events[-1].code, FailureCode.PROTOCOL_FAILED)
        self.adapter.error = None
        self.assertIsInstance(await self.bridge.receive_frame(self.received()), RemoteNotice)

    async def test_old_frame_is_rejected_before_the_adapter_can_commit_replay_state(self):
        stale = replace(self.login.stamp, login_id="22222222-2222-4222-8222-222222222222")
        with self.assertRaises(StaleOperationError):
            await self.bridge.receive_frame(FrameReceived(stale, "old-frame"))
        self.assertEqual(self.adapter.calls, [])
        self.assertEqual(self.sink.events, [])

    async def test_late_plaintext_cannot_be_published_after_logout(self):
        header = AuthenticatedHeader(SESSION, BOB, PEER_DEVICE, ALICE, DEVICE, 1)
        self.adapter.result = AuthenticatedMessage(header, b"private-late-plaintext", None, None)
        self.adapter.release = threading.Event()
        task = asyncio.create_task(self.bridge.receive_frame(self.received()))
        try:
            self.assertTrue(await asyncio.to_thread(self.adapter.started.wait, 1))
            self.current = False
        finally:
            self.adapter.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertEqual(self.sink.events, [])

    async def test_cancellation_retires_adapter_and_close_waits_for_inflight_work(self):
        self.adapter.release = threading.Event()
        task = asyncio.create_task(self.bridge.receive_frame(self.received()))
        try:
            self.assertTrue(await asyncio.to_thread(self.adapter.started.wait, 1))
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            with self.assertRaises(MessagingBridgeError):
                await self.bridge.encrypt_for_peer(peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"new")
        finally:
            self.adapter.release.set()
        self.assertEqual(await self.bridge.close(), 1)
        self.assertEqual(self.adapter.close_count, 1)
        self.assertEqual(self.sink.events, [])

    async def test_public_lifecycle_methods_are_forwarded_without_private_state_access(self):
        self.assertEqual((await self.bridge.get_session_info(SESSION)).session_id, SESSION)
        self.assertTrue(await self.bridge.abort_handshake(SESSION))
        await self.bridge.close_session(SESSION)
        self.assertEqual(await self.bridge.invalidate_peer(PEER_DEVICE), 2)
        self.assertEqual(await self.bridge.close_peer(PEER_DEVICE), 3)
        self.assertEqual(await self.bridge.cleanup_inactive(), 4)
        self.assertEqual(await self.bridge.close(), 1)
        self.assertEqual(await self.bridge.close(), 1)
        self.assertEqual(self.adapter.close_count, 1)

    async def test_wrong_adapter_binding_fails_closed_without_publishing(self):
        self.adapter.action = HandshakeAction(replace(self.adapter.info, local_user_id=BOB), {})
        with self.assertRaises(MessagingBridgeError) as caught:
            await self.bridge.start_handshake(peer_user_id=BOB, peer_device_id=PEER_DEVICE)
        self.assertEqual(caught.exception.kind, "adapter")
        self.assertEqual(self.sink.events, [])

    async def test_unknown_adapter_result_cannot_escape_as_an_application_event(self):
        self.adapter.result = {"private": "unsupported-object"}
        with self.assertRaises(MessagingBridgeError):
            await self.bridge.receive_frame(self.received())
        self.assertEqual(self.sink.events, [])

    async def test_event_delivery_failure_retires_committed_crypto_without_retry(self):
        class BrokenSink:
            def publish(self, event):
                raise RuntimeError("private-queue-error")

        self.bridge._sink = BrokenSink()
        with self.assertRaises(MessagingBridgeError) as caught:
            await self.bridge.receive_frame(self.received())
        self.assertEqual(caught.exception.kind, "events")
        self.assertNotIn("private", str(caught.exception))
        self.assertEqual(len(self.adapter.calls), 1)
        await self.bridge.close()
        self.assertEqual(self.adapter.close_count, 1)

    async def test_invalid_inputs_do_not_allocate_protocol_state(self):
        with self.assertRaises(ApplicationContractError):
            await self.bridge.start_handshake(peer_user_id="private-invalid-id", peer_device_id=PEER_DEVICE)
        with self.assertRaises(ApplicationContractError):
            await self.bridge.encrypt_for_peer(peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext="private-text")
        self.assertEqual(self.adapter.calls, [])

    async def test_events_and_bridge_reject_login_credentials_as_event_origins(self):
        with self.assertRaises(ApplicationContractError):
            MessagingBridge(self.login, self.adapter, is_current=lambda origin: True, event_sink=self.sink)
        with self.assertRaises(ApplicationContractError):
            RemoteNotice(self.login, "error", None, None, "bad")
        with self.assertRaises(ApplicationContractError):
            EncryptedFramePrepared(self.login, SESSION, BOB, PEER_DEVICE, "opaque")


if __name__ == "__main__":
    unittest.main()
