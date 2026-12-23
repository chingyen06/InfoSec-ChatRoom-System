import asyncio
import tempfile
import unittest
import uuid
from dataclasses import asdict
from unittest.mock import patch

from client.application.auth import AuthenticatedResult, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.lifecycle import ContentStatus, LocalContent
from client.config import ClientSettings
from client.protocol.constants import MAX_PLAINTEXT_BYTES
from tests.client.chat_fixtures import ChatApplication
from tests.client.test_messages import BOB
from tests.client.test_schema_v2 import PEER_DEVICE, SERVER


class ChatApplicationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-chat-app-")
        self.addCleanup(self.temporary.cleanup)
        self.app = ChatApplication(ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.temporary.name))
        await self.app.login(SERVER, "alice", "fixture-password")
        await self.app.initialize_device()
        await self.app.chat_connect()

    async def asyncTearDown(self):
        await self.app.logout()

    async def establish(self):
        progress = await self.app.chat_handshake("bob", PEER_DEVICE)
        await self.app.harness.until(lambda: any(session.state == "active" for session in self.app._messaging.session_snapshots()))
        return progress.value.value.session.session_id

    async def test_prepare_receive_is_bound_to_runtime_and_does_not_start_a_session(self):
        before = (await self.app.chat_updates()).value.view.runtime_id
        prepared = await self.app.chat_prepare_peer("bob", PEER_DEVICE)
        self.assertEqual(prepared.context, self.app._auth.current_session.context.stamp)
        self.assertEqual(prepared.value.runtime_id, before)
        self.assertEqual(prepared.value.value.device_id, PEER_DEVICE)
        self.assertEqual(self.app._messaging.session_snapshots(), ())
        await self.establish()
        self.assertTrue(self.app._messaging.session_snapshots())

    async def test_chat_update_exposes_only_outbox_metadata_and_guarded_plaintext(self):
        sid = await self.establish()
        await self.app.chat_send(local_id=str(uuid.uuid4()), session_id=sid, peer_user_id=BOB,
                                 peer_device_id=PEER_DEVICE, text="真正的訊息")
        await self.app.peer_send("回應內容")
        await self.app.harness.until(lambda: bool(self.app._messaging._run.plaintext))
        result = await self.app.chat_updates()
        self.assertEqual(result.context, self.app._auth.current_session.context.stamp)
        self.assertEqual(result.value.view.runtime_id, result.value.batch.runtime_id)
        self.assertTrue(result.value.outbox)
        self.assertEqual(set(asdict(result.value.outbox[0])), {"local_id", "peer_id", "recipient_device_id",
                         "session_id", "state", "attempts", "server_message_id"})
        mid = next(iter(self.app._messaging._run.plaintext))
        content = await self.app.chat_content(mid)
        self.assertEqual(content.value.value.plaintext, "回應內容".encode())
        self.assertNotIn("回應內容", repr(content))
        await self.app.chat_stop()
        self.assertEqual((await self.app.chat_content(mid)).value.value.status, ContentStatus.MISSING_KEYS)

    async def test_runtime_change_while_polling_does_not_drain_event_batch(self):
        entered, release = asyncio.Event(), asyncio.Event()
        async def delayed():
            entered.set()
            await release.wait()
            return ()
        with patch.object(self.app._messaging, "outbox_items", delayed), patch.object(
                self.app._messaging, "drain_event_batch", wraps=self.app._messaging.drain_event_batch) as drain:
            work = asyncio.create_task(self.app.chat_updates())
            await asyncio.wait_for(entered.wait(), 1)
            await self.app.stop_messaging()
            release.set()
            with self.assertRaises(StaleOperationError):
                await work
            self.assertFalse(drain.called)

    async def test_late_content_is_discarded_after_logout(self):
        entered, release = asyncio.Event(), asyncio.Event()
        stamp = self.app._auth.current_session.context.stamp
        async def delayed(mid):
            entered.set()
            await release.wait()
            return AuthenticatedResult(stamp, LocalContent(ContentStatus.AVAILABLE, b"late-secret"))
        with patch.object(self.app, "local_content", delayed):
            work = asyncio.create_task(self.app.chat_content(str(uuid.uuid4())))
            await asyncio.wait_for(entered.wait(), 1)
            await self.app.logout()
            release.set()
            with self.assertRaises(StaleOperationError):
                await work

    async def test_message_validation_happens_before_crypto_or_storage(self):
        with patch.object(self.app, "send_message", side_effect=AssertionError("invalid input reached crypto")):
            for text in ("", "  \n", "\ud800", "字" * (MAX_PLAINTEXT_BYTES // 3 + 1), None):
                with self.subTest(value_type=type(text).__name__), self.assertRaises(ApplicationContractError):
                    await self.app.chat_send(local_id=str(uuid.uuid4()), session_id=str(uuid.uuid4()),
                                             peer_user_id=BOB, peer_device_id=PEER_DEVICE, text=text)
