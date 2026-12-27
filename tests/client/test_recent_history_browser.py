import asyncio
import tempfile
import threading
import unittest
from unittest.mock import patch

from client.application.auth import StaleOperationError
from client.application.browser import BrowserApplication
from client.config import ClientSettings
from client.storage.messages import MessageRepository
from tests.client.test_auth import FakeRestClient, default_handler
from tests.client.test_messages import BOB
from tests.client.test_recent_history import historical
from tests.client.test_schema_v2 import DEVICE, SERVER, SESSION, OTHER_SESSION


class BrowserRecentHistoryTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-recent-browser-")
        self.payload = [historical(1), historical(2, session_id=OTHER_SESSION)]
        async def handler(method, path, kwargs):
            if path == "/messages":
                return self.payload
            return await default_handler(method, path, kwargs)
        self.client = FakeRestClient(handler)
        settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.temporary.name)
        self.browser = BrowserApplication(settings, client_factory=lambda config: self.client)
        await self.browser.login(SERVER, "alice", "fixture-password")

    async def asyncTearDown(self):
        await self.browser.logout()
        await self.browser._recent.close()
        await self.browser._messaging.close()
        self.temporary.cleanup()

    async def test_refresh_and_filtered_local_history_share_cache_without_changing_unfiltered_view(self):
        result = await self.browser.refresh_recent_history(BOB)
        self.assertEqual((result.value.inserted, result.value.maximum, result.value.is_complete_history), (2, 100, False))
        filtered = await self.browser.history(BOB, device_id=DEVICE, session_id=SESSION)
        self.assertEqual([row.message_id for row in filtered.value.rows], [historical(1)["id"]])
        unfiltered = await self.browser.history(BOB)
        self.assertEqual(len(unfiltered.value.rows), 2)
        self.assertTrue(all(row.security == "未驗證／未解密" for row in unfiltered.value.rows))
        self.assertEqual(len((await self.browser.conversations()).value), 1)

    async def test_logout_waits_for_cancelled_history_write_before_returning(self):
        original = MessageRepository.import_messages_atomic
        entered, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()
        def delayed(repository, messages):
            loop.call_soon_threadsafe(entered.set)
            if not release.wait(3):
                raise RuntimeError("fixture not released")
            return original(repository, messages)
        with patch.object(MessageRepository, "import_messages_atomic", delayed):
            refreshing = asyncio.create_task(self.browser.refresh_recent_history(BOB))
            logging_out = None
            try:
                await asyncio.wait_for(entered.wait(), 1)
                logging_out = asyncio.create_task(self.browser.logout())
                await asyncio.sleep(.01)
                self.assertFalse(logging_out.done())
            finally:
                release.set()
            with self.assertRaises((asyncio.CancelledError, StaleOperationError)):
                await refreshing
            await asyncio.wait_for(logging_out, 1)
        self.assertIsNone(self.browser._auth.current_session)
