"""Real BrowserApplication -> REST/WebSocket -> FastAPI -> PostgreSQL.

Only fixture identities/approvals and explicit transport faults are injected.
No fake REST client, relay, handshake, encryption, receiving service or Outbox.
"""

import asyncio
import os
import tempfile
import unittest
import uuid
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path

from client.application.browser import BrowserApplication
from client.application.device_initialization import DeviceInitStatus
from client.application.echo_events import EchoOutcome
from client.application.handshakes import HandshakeError
from client.application.lifecycle import ContentStatus, LifecycleStatus
from client.application.messaging_events import PlaintextReceived
from client.application.outbox import SendStatus
from client.application.receive_events import ReceiveOutcome
from client.config import ClientSettings
from client.domain.context import AccountScope
from client.domain.receiving import ReceiveStatus
from client.protocol.errors import ProtocolError
from client.storage.outbox import OutboxRepository, OutboxState
from client.transport.http_client import HttpClient
from tests.member2_backend.fixtures import EphemeralProvider, ObservedTransport


@dataclass(repr=False)
class Client:
    app: BrowserApplication
    provider: EphemeralProvider
    settings: ClientSettings
    username: str
    password: str
    user_id: str
    device_id: str
    scope: AccountScope
    wires: list
    events: list


@unittest.skipUnless(os.getenv("RUN_BACKEND_INTEGRATION") == "1", "Explicit isolated backend stack required")
class ApplicationBackendTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.http = os.environ["TEST_BACKEND_HTTP_URL"]
        self.backend_ref = os.environ["M2_BACKEND_REF"]
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-real-apps-")
        self.clients, self.approved = [], {}
        self.addCleanup(self.temporary.cleanup)
        self.addAsyncCleanup(self.close_clients)
        self.a = await self.create_client("alice")
        self.b = await self.create_client("bob")
        self.assertNotEqual(self.a.settings.data_dir, self.b.settings.data_dir)
        self.assertNotEqual(self.a.device_id, self.b.device_id)

    async def close_clients(self):
        for client in reversed(self.clients):
            await client.app.logout()
            await client.app._messaging.close()
            self.assertTrue(all(wire.closed for wire in client.wires))

    def application(self, settings, provider, wires):
        def factory(config, *, event_sink):
            wire = ObservedTransport(config, event_sink=event_sink, open_timeout=5, close_timeout=2)
            wires.append(wire)
            return wire
        return BrowserApplication(settings, identity_provider=provider, security_provider=provider, transport_factory=factory)

    async def create_client(self, label, *, account=None):
        settings = ClientSettings.from_env({}, rest_url=self.http,
                    data_dir=str(Path(self.temporary.name) / (label + "-" + uuid.uuid4().hex)))
        provider, wires = EphemeralProvider(self.approved), []
        app = self.application(settings, provider, wires)
        username = account.username if account else "m222_" + label + "_" + uuid.uuid4().hex[:12]
        password = account.password if account else "test-" + uuid.uuid4().hex
        # Keep cleanup ownership even if registration/initialization fails.
        client = Client(app, provider, settings, username, password, "", "", None, wires, [])
        self.clients.append(client)
        if account is None:
            await app.register(self.http, username, password)
        session = await app.login(self.http, username, password)
        client.user_id, client.scope = session.context.scope.account_id, session.context.scope
        provider.provision(client.scope)
        result = await app.initialize_device()
        self.assertEqual(result.value.status, DeviceInitStatus.READY)
        client.device_id = result.context.device_id
        self.assertEqual((await app.chat_connect()).value.value.status, LifecycleStatus.CONNECTED)
        return client

    async def update(self, client):
        update = (await client.app.chat_updates()).value
        client.events.extend(update.batch.events)
        self.assertTrue(all(event.context == update.batch.context for event in update.batch.events))
        return update

    async def wait(self, operation, *, timeout=8):
        async def poll():
            while True:
                result = await operation()
                if result:
                    return result
                await asyncio.sleep(.01)
        return await asyncio.wait_for(poll(), timeout)

    async def establish(self, sender=None, receiver=None):
        sender, receiver = sender or self.a, receiver or self.b
        await receiver.app.prepare_peer(sender.username, sender.device_id)
        action = (await sender.app.chat_handshake(receiver.username, receiver.device_id)).value.value
        sid = action.session.session_id
        async def both_active():
            first, second = await self.update(sender), await self.update(receiver)
            return all(any(session.session_id == sid and session.state == "active" for session in update.sessions)
                       for update in (first, second))
        await self.wait(both_active)
        return sid

    def repository(self, client):
        return OutboxRepository(client.app._database, client.scope)

    async def send(self, sender, receiver, sid, text):
        local_id = str(uuid.uuid4())
        result = await sender.app.chat_send(local_id=local_id, session_id=sid, peer_user_id=receiver.user_id,
                                           peer_device_id=receiver.device_id, text=text)
        self.assertIn(result.value.value.status, (SendStatus.AWAITING_CONFIRMATION, SendStatus.TERMINAL))
        async def stored():
            await self.update(sender)
            record = self.repository(sender).get(local_id, sender.device_id)
            return record if record and record.state == OutboxState.STORED else None
        return await self.wait(stored)

    async def received(self, receiver, text):
        async def delivered():
            await self.update(receiver)
            return next((event for event in receiver.events if isinstance(event, PlaintextReceived)
                         and event.plaintext == text.encode()), None)
        return await self.wait(delivered)

    async def history(self, client, peer):
        http = HttpClient(client.settings)
        token = (await http.request("POST", "/login", json_body={"username": client.username, "password": client.password}))["access_token"]
        return await http.request("GET", "/messages", token=token,
                                  params={"peer_id": peer.user_id, "device_id": client.device_id, "type": "message"})

    async def test_real_application_handshake_bidirectional_echo_history_and_no_read_claim(self):
        sid = await self.establish()
        first = await self.send(self.a, self.b, sid, "Alice 的實際加密訊息")
        incoming = await self.received(self.b, "Alice 的實際加密訊息")
        self.assertEqual(first.server_message_id, incoming.unsigned_server_id)
        await self.send(self.b, self.a, sid, "Bob 的實際加密回應")
        await self.received(self.a, "Bob 的實際加密回應")
        for client, peer in ((self.a, self.b), (self.b, self.a)):
            refreshed = await client.app.refresh_recent_history(peer.user_id, device_id=client.device_id, session_id=sid)
            self.assertEqual((refreshed.value.fetched, refreshed.value.inserted, refreshed.value.duplicates), (2, 0, 2))
            self.assertFalse(refreshed.value.is_complete_history)
            rows = (await client.app.history(peer.user_id)).value.rows
            self.assertEqual(len(rows), 2)
            self.assertTrue(all(row.session_id == sid for row in rows))
            with closing(client.app._database.connect()) as db:
                self.assertTrue(all(row[0] == 0 for row in db.execute("SELECT is_read FROM message_states")))
                self.assertEqual(db.execute("SELECT COUNT(*) FROM envelopes WHERE type='key_exchange'").fetchone()[0], 0)
            raw = client.app._database.path.read_bytes()
            self.assertNotIn("Alice 的實際加密訊息".encode(), raw)
            self.assertNotIn("Bob 的實際加密回應".encode(), raw)
        self.assertEqual(len(await self.history(self.a, self.b)), 2)

    async def test_unknown_real_write_and_original_retry_after_fresh_handshake(self):
        sid = await self.establish()
        wire = self.a.wires[-1]
        wire.suppress_echo = wire.fail_after_write = True
        local_id = str(uuid.uuid4())
        result = (await self.a.app.chat_send(local_id=local_id, session_id=sid, peer_user_id=self.b.user_id,
                    peer_device_id=self.b.device_id, text="已送達但結果不明")).value.value
        self.assertEqual(result.status, SendStatus.RESULT_UNKNOWN)
        await self.received(self.b, "已送達但結果不明")
        old = self.repository(self.a).get(local_id, self.a.device_id)
        self.assertEqual(old.state, OutboxState.UNKNOWN)
        wire.suppress_echo = wire.fail_after_write = False
        new_sid = await self.establish()
        self.assertNotEqual(new_sid, sid)
        await self.a.app.chat_retry_send(local_id)
        async def confirmed():
            await self.update(self.a)
            row = self.repository(self.a).get(local_id, self.a.device_id)
            return row if row.state == OutboxState.STORED else None
        current = await self.wait(confirmed)
        self.assertEqual((current.frame_json, current.session_id, current.sequence), (old.frame_json, old.session_id, old.sequence))
        self.assertEqual(current.attempt_count, 2)
        self.assertEqual(wire.attempts, [old.frame_json, old.frame_json])
        self.assertEqual(len(await self.history(self.a, self.b)), 1)
        self.assertEqual(self.a.provider.adapters[-1].get_session_info(new_sid).sent_count, 0)

    async def test_application_restart_reuses_device_but_never_restores_old_session_plaintext(self):
        sid = await self.establish()
        await self.send(self.a, self.b, sid, "重啟前的內容")
        incoming = await self.received(self.b, "重啟前的內容")
        old_runtime = (await self.b.app.messaging_view()).runtime_id
        old_device = self.b.device_id
        await self.b.app.logout()
        await self.b.app._messaging.close()
        wires = []
        app = self.application(self.b.settings, self.b.provider, wires)
        restarted = Client(app, self.b.provider, self.b.settings, self.b.username, self.b.password,
                           self.b.user_id, old_device, self.b.scope, wires, [])
        self.clients.append(restarted)
        await app.login(self.http, restarted.username, restarted.password)
        initialized = await app.initialize_device()
        self.assertEqual(initialized.context.device_id, old_device)
        self.assertEqual((await app.chat_connect()).value.value.status, LifecycleStatus.CONNECTED)
        self.assertNotEqual((await app.messaging_view()).runtime_id, old_runtime)
        content = (await app.chat_content(incoming.unsigned_server_id)).value.value
        self.assertEqual((content.status, content.plaintext), (ContentStatus.MISSING_KEYS, None))
        with self.assertRaises(ProtocolError):
            restarted.provider.adapters[-1].get_session_info(sid)
        self.b = restarted
        new_sid = await self.establish()
        self.assertNotEqual(new_sid, sid)
        await self.send(self.a, self.b, new_sid, "重啟後新會話")
        await self.received(self.b, "重啟後新會話")

    async def test_backend_revocation_closes_real_socket_and_blocks_old_device(self):
        sid = await self.establish()
        record = await self.send(self.a, self.b, sid, "撤銷前")
        await self.received(self.b, "撤銷前")
        http = HttpClient(self.b.settings)
        token = (await http.request("POST", "/login", json_body={"username": self.b.username, "password": self.b.password}))["access_token"]
        response = await http.request("DELETE", "/devices/" + self.b.device_id, token=token)
        self.assertEqual(response["status"], "revoked")
        async def retired():
            return (await self.b.app.messaging_view()).status == LifecycleStatus.IDENTITY_UNAVAILABLE
        await self.wait(retired)
        self.assertEqual((await self.b.app.chat_content(record.server_message_id)).value.value.plaintext, None)
        self.assertEqual((await self.b.app.initialize_device()).value.status, DeviceInitStatus.REVOKED)
        self.assertNotEqual((await self.b.app.start_messaging()).status, LifecycleStatus.CONNECTED)
        with self.assertRaises(HandshakeError):
            await self.a.app.chat_handshake(self.b.username, self.b.device_id)
        result = (await self.a.app.chat_send(local_id=str(uuid.uuid4()), session_id=sid, peer_user_id=self.b.user_id,
                    peer_device_id=self.b.device_id, text="撤銷後不得送出")).value.value
        self.assertEqual(result.status, SendStatus.NOT_READY)
        self.assertEqual(len(await self.history(self.a, self.b)), 1)

    async def test_account_switch_cannot_show_old_content_or_reuse_device_binding(self):
        sid = await self.establish()
        record = await self.send(self.b, self.a, sid, "只屬於原帳號")
        await self.received(self.a, "只屬於原帳號")
        old_login = (await self.a.app.chat_updates()).context
        username, password = "m222_carol_" + uuid.uuid4().hex[:12], "test-" + uuid.uuid4().hex
        await self.a.app.register(self.http, username, password)
        switched = await self.a.app.login(self.http, username, password)
        self.assertNotEqual(switched.context.scope, old_login.scope)
        self.assertNotEqual(switched.context.login_id, old_login.login_id)
        self.assertIsNone(switched.context.device_id)
        self.assertEqual((await self.a.app.conversations()).value, ())
        self.assertEqual((await self.a.app.chat_content(record.server_message_id)).value.value.status, ContentStatus.NOT_FOUND)
        self.assertEqual((await self.a.app.messaging_events()).events, ())
        self.assertEqual((await self.a.app.start_messaging()).status, LifecycleStatus.IDENTITY_UNAVAILABLE)
        returned = await self.a.app.login(self.http, self.a.username, self.a.password)
        self.assertNotEqual(returned.context.login_id, old_login.login_id)
        self.assertEqual((await self.a.app.initialize_device()).context.device_id, self.a.device_id)
        self.assertEqual((await self.a.app.chat_content(record.server_message_id)).value.value.status, ContentStatus.MISSING_KEYS)

    async def test_corrupt_signature_crosses_real_backend_but_is_not_delivered_as_plaintext(self):
        sid = await self.establish()
        self.a.wires[-1].corrupt_signature = True
        result = await self.a.app.chat_send(local_id=str(uuid.uuid4()), session_id=sid, peer_user_id=self.b.user_id,
                                           peer_device_id=self.b.device_id, text="不得交付的內容")
        async def rejected():
            await self.update(self.b)
            return next((event for event in self.b.events if isinstance(event, ReceiveOutcome)
                         and event.status == ReceiveStatus.REJECTED), None)
        outcome = await self.wait(rejected)
        content = (await self.b.app.chat_content(outcome.message_id)).value.value
        self.assertIsNone(content.plaintext)
        self.assertFalse(any(isinstance(event, PlaintextReceived) for event in self.b.events))
        await self.update(self.a)
        self.assertNotEqual(self.repository(self.a).get(result.value.value.local_id, self.a.device_id).state, OutboxState.STORED)
        self.assertEqual(len(await self.history(self.a, self.b)), 1)

    async def test_offline_history_and_missing_keys_with_explicit_backend_capability(self):
        sid = await self.establish()
        await self.b.app.chat_stop()
        wire = self.a.wires[-1]
        wire.suppress_echo = wire.fail_after_write = True
        local_id = str(uuid.uuid4())
        result = await self.a.app.chat_send(local_id=local_id, session_id=sid, peer_user_id=self.b.user_id,
                                           peer_device_id=self.b.device_id, text="對方離線時的密文")
        self.assertEqual(result.value.value.status, SendStatus.RESULT_UNKNOWN)
        history = await self.history(self.a, self.b)
        self.assertEqual(len(history), 1)
        message_id = history[0]["id"]
        await self.b.app.chat_connect()
        await asyncio.sleep(.25)
        update = await self.update(self.b)
        pushed = [event for event in update.batch.events if isinstance(event, ReceiveOutcome)
                  and event.message_id == message_id]
        # Neither backend pushes pending data just because a socket reconnects.
        self.assertEqual(pushed, [])
        wire.suppress_echo = wire.fail_after_write = False
        await self.establish()
        await self.a.app.chat_retry_send(local_id)
        async def confirmed():
            await self.update(self.a)
            record = self.repository(self.a).get(local_id, self.a.device_id)
            return record if record.state == OutboxState.STORED else None
        record = await self.wait(confirmed)
        self.assertEqual(record.server_message_id, message_id)
        self.assertEqual(wire.attempts[0], wire.attempts[1])
        async def pending_receipt():
            await self.update(self.b)
            return next((event for event in self.b.events if isinstance(event, ReceiveOutcome)
                         and event.message_id == message_id), None)
        # protocol-integration forwards a retry only while delivered_at is null;
        # main echoes duplicate IDs without forwarding them to the recipient.
        if self.backend_ref == "main":
            await asyncio.sleep(.2)
            self.assertIsNone(await pending_receipt(), "Recheck main: duplicate forwarding behavior changed")
        else:
            outcome = await self.wait(pending_receipt)
            self.assertEqual(outcome.status, ReceiveStatus.MISSING_KEYS)
        recent = await self.b.app.refresh_recent_history(self.a.user_id, device_id=self.b.device_id)
        self.assertEqual(recent.value.fetched, 1)
        self.assertEqual((await self.b.app.chat_content(message_id)).value.value.status, ContentStatus.MISSING_KEYS)
        self.assertFalse(any(isinstance(event, PlaintextReceived) for event in self.b.events))

    async def test_other_device_of_same_account_cannot_consume_foreign_sender_echo(self):
        other = await self.create_client("otherdevice", account=self.a)
        sid = await self.establish()
        record = await self.send(self.a, self.b, sid, "只屬於傳送裝置的回聲")
        await self.received(self.b, "只屬於傳送裝置的回聲")
        await asyncio.sleep(.2)
        await self.update(other)
        frames = [frame for frame in other.wires[-1].received if frame.get("type") == "message"
                  and frame["data"].get("id") == record.server_message_id]
        self.assertEqual(bool(frames), self.backend_ref == "main")
        self.assertFalse(any(isinstance(event, (PlaintextReceived, EchoOutcome)) for event in other.events))
        self.assertEqual((await other.app.history(self.b.user_id, device_id=other.device_id)).value.rows, ())

    async def test_live_backup_restore_does_not_transmit_or_reset_active_chat_session(self):
        from client.application.backups import BackupStatus
        from client.recovery.adapters.aesgcm_cipher import InMemoryDemoKeyProvider
        from unittest.mock import patch

        sid = await self.establish()
        record = await self.send(self.a, self.b, sid, "恢復只新增本機歷史")
        await self.received(self.b, "恢復只新增本機歷史")
        client = self.b
        keys = InMemoryDemoKeyProvider()
        keys.create_ephemeral_key(client.user_id)
        class BackupFixture:
            async def backup_keys(self, context):
                return keys if (context.scope, context.device_id) == (client.scope, client.device_id) else None
        client.app._backups._security = BackupFixture()
        self.assertEqual((await client.app.create_backup("live.enc")).value.status, BackupStatus.BACKED_UP)
        with closing(client.app._database.connect()) as db:
            with db:
                db.execute("DELETE FROM envelopes WHERE message_id=?", (record.server_message_id,))
        adapter = client.provider.adapters[-1]
        before = adapter.get_session_info(sid)
        frames = tuple(len(wire.attempts) for peer in (self.a, self.b) for wire in peer.wires)
        with patch.object(adapter, "receive_frame", side_effect=AssertionError("restore invoked chat decryption")), \
             patch.object(adapter, "encrypt_for_peer", side_effect=AssertionError("restore invoked chat encryption")):
            preview = (await client.app.preview_restore("live.enc")).value
            self.assertEqual((preview.status, preview.inserted), (BackupStatus.PREVIEW_READY, 1))
            restored = (await client.app.restore_backup("live.enc", preview.preview_id)).value
            self.assertEqual((restored.status, restored.inserted), (BackupStatus.RESTORED, 1))
        after = adapter.get_session_info(sid)
        self.assertEqual(after, before)
        self.assertEqual(tuple(len(wire.attempts) for peer in (self.a, self.b) for wire in peer.wires), frames)
        update = await self.update(client)
        self.assertFalse(any(isinstance(event, PlaintextReceived) for event in update.batch.events))
        with closing(client.app._database.connect()) as db:
            self.assertEqual(db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0], 0)
            self.assertEqual(tuple(db.execute("SELECT verification_state,decryption_state,is_read FROM message_states").fetchone()),
                             ("pending", "pending", 0))
        await self.send(self.a, self.b, sid, "恢復後原會話繼續收發")
        await self.received(self.b, "恢復後原會話繼續收發")
