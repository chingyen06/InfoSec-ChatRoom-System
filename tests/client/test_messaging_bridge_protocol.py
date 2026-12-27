"""Real Member 3 integration with trusted fixture keys in memory, no backend."""

import asyncio
import base64
import json
import unittest
import uuid

from client.application.context import LoginContext
from client.application.events import FrameReceived, MessageStored, OperationFailed
from client.application.messaging_events import HandshakeProgress, PlaintextReceived, RemoteNotice, SenderEchoReceived
from client.crypto.key_manager import generate_ed25519_keypair
from client.domain.context import AccountScope
from client.integrations.messaging import MessagingBridge, MessagingBridgeError
from client.protocol.messaging_adapter import MessagingAdapter
from tests.client.test_messages import ALICE, BOB
from tests.client.test_messaging_bridge import Sink
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER


def relay(origin, frame_json):
    frame = json.loads(frame_json)
    frame["data"].update(sender_id=origin.scope.account_id, sender_device_id=origin.device_id)
    if frame["type"] == "message":
        frame["data"].update(type="message", id=str(uuid.uuid4()), created_at="2026-12-16T00:00:00Z")
    return json.dumps(frame, ensure_ascii=False)


class RealMessagingBridgeTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.keys = {}
        self.bridges = []
        self.sinks = []
        for user, device in ((ALICE, DEVICE), (BOB, PEER_DEVICE)):
            context = LoginContext(AccountScope(SERVER, user), "fixture-token", device_id=device).stamp
            signing, public = generate_ed25519_keypair()
            self.keys[(SERVER, user, device)] = public
            adapter = MessagingAdapter(
                scope=context.scope, local_device_id=device, signing_private_key=signing,
                resolve_key=lambda scope, peer, peer_device: self.keys.get((scope.server_url, peer, peer_device)),
            )
            sink = Sink()
            self.sinks.append(sink)
            self.bridges.append(MessagingBridge(context, adapter, is_current=lambda origin: True, event_sink=sink))
        self.a, self.b = self.bridges

    async def asyncTearDown(self):
        for bridge in self.bridges:
            await bridge.close()

    async def handshake(self):
        action = await self.a.start_handshake(peer_user_id=BOB, peer_device_id=PEER_DEVICE)
        for sender, receiver in ((self.a, self.b), (self.b, self.a), (self.a, self.b), (self.b, self.a)):
            self.assertIsInstance(action, HandshakeProgress)
            self.assertIsNotNone(action.outgoing_frame)
            action = await receiver.receive_frame(FrameReceived(receiver.context, relay(sender.context, action.outgoing_frame)))
        self.assertIsNone(action.outgoing_frame)
        self.assertEqual(action.session.state, "active")
        for bridge in self.bridges:
            self.assertEqual((await bridge.get_session_info(action.session.session_id)).state, "active")
        return action.session.session_id

    async def test_real_handshake_and_bidirectional_encrypted_message_delivery(self):
        sid = await self.handshake()
        for sender, receiver in ((self.a, self.b), (self.b, self.a)):
            prepared = await sender.encrypt_for_peer(
                peer_user_id=receiver.context.scope.account_id, peer_device_id=receiver.context.device_id,
                plaintext="記憶體中的測試明文".encode(), session_id=sid,
            )
            raw = relay(sender.context, prepared.raw_frame)
            echo = await sender.receive_frame(FrameReceived(sender.context, raw))
            self.assertIsInstance(echo, SenderEchoReceived)
            incoming = await receiver.receive_frame(FrameReceived(receiver.context, raw))
            self.assertIsInstance(incoming, PlaintextReceived)
            self.assertEqual(incoming.plaintext, "記憶體中的測試明文".encode())
            self.assertEqual(incoming.header.session_id, sid)
            self.assertEqual(incoming.unsigned_server_id, json.loads(raw)["data"]["id"])
            self.assertNotIn("記憶體", repr(incoming))
        self.assertFalse(any(isinstance(event, MessageStored) for sink in self.sinks for event in sink.events))

    async def test_real_replay_rejection_does_not_reset_or_repeat_crypto(self):
        sid = await self.handshake()
        prepared = await self.a.encrypt_for_peer(peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"first", session_id=sid)
        raw = relay(self.a.context, prepared.raw_frame)
        await self.b.receive_frame(FrameReceived(self.b.context, raw))
        with self.assertRaises(MessagingBridgeError) as caught:
            await self.b.receive_frame(FrameReceived(self.b.context, raw))
        self.assertEqual(caught.exception.kind, "protocol")
        self.assertIsInstance(self.sinks[1].events[-1], OperationFailed)
        next_frame = await self.a.encrypt_for_peer(peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"next", session_id=sid)
        incoming = await self.b.receive_frame(FrameReceived(self.b.context, relay(self.a.context, next_frame.raw_frame)))
        self.assertEqual((incoming.plaintext, incoming.header.sequence), (b"next", 2))
        self.assertEqual(sum(isinstance(event, PlaintextReceived) for event in self.sinks[1].events), 2)

    async def test_real_tampering_never_publishes_plaintext_or_consumes_valid_replay_slot(self):
        sid = await self.handshake()
        prepared = await self.a.encrypt_for_peer(peer_user_id=BOB, peer_device_id=PEER_DEVICE, plaintext=b"private-plaintext", session_id=sid)
        original = relay(self.a.context, prepared.raw_frame)
        changed = json.loads(original)
        ciphertext = bytearray(base64.b64decode(changed["data"]["ciphertext"]))
        ciphertext[0] ^= 1
        changed["data"]["ciphertext"] = base64.b64encode(ciphertext).decode()
        with self.assertRaises(MessagingBridgeError):
            await self.b.receive_frame(FrameReceived(self.b.context, json.dumps(changed)))
        self.assertFalse(any(isinstance(event, PlaintextReceived) for event in self.sinks[1].events))
        valid = await self.b.receive_frame(FrameReceived(self.b.context, original))
        self.assertEqual(valid.plaintext, b"private-plaintext")

    async def test_real_ack_and_error_notices_do_not_change_session_state(self):
        sid = await self.handshake()
        before = await self.a.get_session_info(sid)
        notices = [
            {"v": 1, "type": "key_exchange_ack", "data": {"session_id": sid, "payload_type": "confirmation"}},
            {"v": 1, "type": "error", "code": "device_revoked", "detail": "untrusted remote text"},
        ]
        for frame in notices:
            event = await self.a.receive_frame(FrameReceived(self.a.context, json.dumps(frame)))
            self.assertIsInstance(event, RemoteNotice)
        self.assertEqual(await self.a.get_session_info(sid), before)

    async def test_missing_trusted_key_fails_without_a_handshake_frame_or_generated_identity(self):
        self.keys.clear()
        with self.assertRaises(MessagingBridgeError):
            await self.a.start_handshake(peer_user_id=BOB, peer_device_id=PEER_DEVICE)
        self.assertEqual(len(self.sinks[0].events), 1)
        self.assertIsInstance(self.sinks[0].events[0], OperationFailed)


if __name__ == "__main__":
    unittest.main()
