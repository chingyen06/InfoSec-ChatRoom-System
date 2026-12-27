import asyncio
import unittest
from unittest.mock import patch

from client.application.browser import BrowserApplication
from client.application.auth import StaleOperationError
from client.application.device_initialization import DeviceInitStatus
from client.application.lifecycle import LifecycleStatus
from tests.client import test_lifecycle as fixtures
from tests.client import test_outbox as storage_fixtures
from tests.client.test_auth import FakeRestClient
from tests.client.test_schema_v2 import DEVICE, SERVER


class BrowserLifecycleTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.driver = fixtures.LifecycleTests()
        await self.driver.asyncSetUp()
        self.browser = BrowserApplication(
            self.driver.settings, client_factory=lambda settings: FakeRestClient(self.driver.harness.rest),
            identity_provider=self.driver.identity, security_provider=self.driver.security,
            transport_factory=self.driver.make_wire,
        )
        await self.browser.login(SERVER, "alice", "fixture-password")
        context = self.browser._auth.current_session.context
        self.browser._auth.bind_device(context.stamp, DEVICE)
        self.context = self.browser._auth.current_session.context.stamp
        storage_fixtures.seed(self.browser._database, self.context)

    async def asyncTearDown(self):
        await self.browser.logout()
        await self.browser._messaging.close()
        await self.driver.asyncTearDown()

    async def test_browser_logout_waits_for_connection_close_and_clears_event_batch(self):
        self.assertEqual((await self.browser.start_messaging()).status, LifecycleStatus.CONNECTED)
        await self.browser.logout()
        self.assertTrue(self.driver.wires[-1].closes)
        self.assertEqual((await self.browser.messaging_view()).status, LifecycleStatus.SIGNED_OUT)
        self.assertEqual((await self.browser.messaging_events()).events, ())

    async def test_server_and_account_switch_retires_previous_runtime_before_new_login_result(self):
        first = await self.browser.start_messaging()
        view = await self.browser.login("https://other.example.test", "bob", "fixture-password")
        self.assertEqual(view.username, "bob")
        self.assertTrue(self.driver.wires[-1].closes)
        self.assertIsNone((await self.browser.messaging_view()).runtime_id)
        self.assertEqual((await self.browser.messaging_events()).events, ())
        self.assertEqual((await self.browser.start_messaging()).status, LifecycleStatus.IDENTITY_UNAVAILABLE)
        self.assertNotEqual(view.context.scope.server_url, self.context.scope.server_url)
        self.assertIsNotNone(first.runtime_id)

    async def test_device_reinitialization_closes_runtime_before_provider_work(self):
        await self.browser.start_messaging()
        result = await self.browser.initialize_device()
        # This fixture provides only load_identity; M2-11 correctly fails closed
        # rather than inventing a material/store implementation during reinit.
        self.assertEqual(result.value.status, DeviceInitStatus.PROVIDER_FAILED)
        self.assertTrue(self.driver.wires[-1].closes)
        self.assertIsNone(self.browser._auth.current_session.context.device_id)
        self.assertEqual((await self.browser.messaging_events()).events, ())

    async def test_old_login_waiting_for_close_cannot_use_a_later_requested_server(self):
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.browser._messaging.stop
        calls = 0

        async def delayed():
            nonlocal calls
            calls += 1
            if calls == 1:
                entered.set()
                await release.wait()
            return await original()

        with patch.object(self.browser._messaging, "stop", delayed):
            old = asyncio.create_task(self.browser.login(SERVER, "alice", "fixture-password"))
            try:
                await asyncio.wait_for(entered.wait(), 1)
                latest = await self.browser.login("https://other.example.test", "bob", "fixture-password")
            finally:
                release.set()
            with self.assertRaises(StaleOperationError):
                await old
        self.assertEqual(latest.username, "bob")
        self.assertEqual(self.browser._auth.current_session.user.username, "bob")
        self.assertEqual(self.browser._auth.current_session.context.scope.server_url, "https://other.example.test")

    async def test_device_initialization_waiting_for_close_cannot_initialize_new_account(self):
        entered, release = asyncio.Event(), asyncio.Event()
        original = self.browser._messaging.stop
        calls = 0

        async def delayed():
            nonlocal calls
            calls += 1
            if calls == 1:
                entered.set()
                await release.wait()
            return await original()

        with patch.object(self.browser._messaging, "stop", delayed):
            old = asyncio.create_task(self.browser.initialize_device())
            try:
                await asyncio.wait_for(entered.wait(), 1)
                await self.browser.login(SERVER, "bob", "fixture-password")
            finally:
                release.set()
            with self.assertRaises(StaleOperationError):
                await old
        self.assertEqual(self.browser._auth.current_session.user.username, "bob")
        self.assertIsNone(self.browser._auth.current_session.context.device_id)
