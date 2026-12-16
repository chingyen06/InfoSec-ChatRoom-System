import asyncio
import tempfile
import threading
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

from client.application.auth import AuthenticationRequired, StaleOperationError
from client.application.browser import BrowserApplication
from client.application.browser_demo import ALICE, BOB, DEMO_SERVER, demo_application
from client.config import ClientSettings
from client.domain.context import AccountScope
from client.storage import LocalDatabase, MessageRepository
from client.storage.database import DATABASE_FILENAME
from client.storage.queries import MessageQueries
from tests.client.test_messages import message_out


class BrowserApplicationTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m2-browser-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.app = demo_application(self.directory)

    async def test_demo_login_and_history_dtos_never_expose_tokens_or_payloads(self):
        session = await self.app.login(DEMO_SERVER, "alice", "demo1234")
        self.assertEqual(session.username, "alice")
        self.assertNotIn("access_token", asdict(session)["context"])
        conversations = await self.app.conversations()
        self.assertEqual([(item.title, item.message_count) for item in conversations.value], [("bob", 7)])
        rows = []
        cursor = None
        while True:
            result = await self.app.history(BOB, cursor)
            rows.extend(result.value.rows)
            cursor = result.value.next_cursor
            if cursor is None:
                break
        self.assertEqual(len(rows), 7)
        self.assertEqual(len({row.message_id for row in rows}), 7)
        for row in rows:
            self.assertEqual(row.security, "未驗證／未解密")
            fields = asdict(row)
            for excluded in ("ciphertext", "nonce", "signature", "raw_json", "access_token"):
                self.assertNotIn(excluded, fields)

    async def test_demo_find_create_and_no_device_registration_flow(self):
        await self.app.login(DEMO_SERVER, "alice", "demo1234")
        peer = await self.app.find_peer("bob")
        opened = await self.app.open_conversation(peer)
        self.assertEqual(opened.value.peer_id, BOB)
        devices = await self.app.own_devices()
        self.assertEqual([item.availability.value for item in devices.value], ["active", "revoked"])
        await self.app.logout()
        user = await self.app.register(DEMO_SERVER, "carol", "demo1234")
        self.assertEqual(user.username, "carol")
        await self.app.login(DEMO_SERVER, "carol", "demo1234")
        self.assertEqual((await self.app.conversations()).value, ())
        self.assertEqual((await self.app.history(BOB)).value.rows, ())

    async def test_logout_prevents_reads_and_rejects_old_peer_results(self):
        await self.app.login(DEMO_SERVER, "alice", "demo1234")
        peer = await self.app.find_peer("bob")
        await self.app.logout()
        with self.assertRaises(AuthenticationRequired):
            await self.app.conversations()
        await self.app.login(DEMO_SERVER, "bob", "demo1234")
        with self.assertRaises(StaleOperationError):
            await self.app.open_conversation(peer)

    async def test_history_never_promotes_legacy_or_future_versions_to_verified_text(self):
        database = LocalDatabase(self.directory / DATABASE_FILENAME)
        repository = MessageRepository(database, AccountScope(DEMO_SERVER, ALICE))
        for number, version in ((20, 1), (21, 99)):
            repository.save_message(message_out(
                id=f"00000000-0000-4000-8000-{number:012x}", version=version,
                ciphertext="private-unverified-content", created_at=f"2026-12-16T09:{number}:00Z",
            ))
        await self.app.login(DEMO_SERVER, "alice", "demo1234")
        result = await self.app.history(BOB)
        self.assertEqual([row.security for row in result.value.rows[:2]], ["未支援版本", "舊版資料／未驗證"])
        self.assertNotIn("private-unverified-content", repr(result.value) + str([asdict(row) for row in result.value.rows]))

    async def test_storage_wait_does_not_block_the_application_event_loop(self):
        await self.app.login(DEMO_SERVER, "alice", "demo1234")
        started, release, finished = asyncio.Event(), threading.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        original = MessageQueries.list_conversations

        def slow_read(queries):
            loop.call_soon_threadsafe(started.set)
            try:
                if not release.wait(5):
                    raise TimeoutError("Test did not release storage")
                return original(queries)
            finally:
                finished.set()

        with patch.object(MessageQueries, "list_conversations", slow_read):
            task = asyncio.create_task(self.app.conversations())
            try:
                await asyncio.wait_for(started.wait(), 3)
                await self.app.logout()
                with self.assertRaises(asyncio.CancelledError):
                    await task
            finally:
                release.set()
                self.assertTrue(await asyncio.to_thread(finished.wait, 3))

    async def test_production_factory_does_not_seed_demo_data(self):
        settings = ClientSettings.from_env({}, rest_url="https://other.example.test", data_dir=str(self.directory / "real"))
        BrowserApplication(settings)
        self.assertFalse((settings.data_dir / DATABASE_FILENAME).exists())


if __name__ == "__main__":
    unittest.main()
