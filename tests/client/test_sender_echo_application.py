import asyncio
import threading
import unittest
import uuid
from dataclasses import replace
from unittest.mock import patch

from client.application.auth import StaleOperationError
from client.application.context import ApplicationContractError
from client.application.echo_events import EchoOutcome
from client.application.events import ApplicationEvent, FrameReceived
from client.application.outbox import SendStatus
from client.domain.echo import EchoStatus
from client.storage.migrations import LocalDatabaseError
from client.storage.outbox import OutboxRepository, OutboxState
from tests.client import test_outbox_send as send_fixtures
from tests.client.test_messaging_bridge import Sink
from tests.client.test_sender_echo import echo


class SenderEchoApplicationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.driver = send_fixtures.OutboxSendTests()
        await self.driver.asyncSetUp()
        self.sink = Sink()
        self.driver.service._echo_sink = self.sink
        await self.driver.send()
        self.raw = echo(self.driver.messenger.sent[0])
        self.frame = FrameReceived(self.driver.context, self.raw)

    async def asyncTearDown(self):
        await self.driver.asyncTearDown()

    async def test_matching_echo_publishes_only_durable_metadata_and_cancels_timeout(self):
        outcome = await self.driver.service.accept_echo(self.frame)
        self.assertEqual(outcome.status, EchoStatus.CONFIRMED)
        self.assertIsInstance(outcome, ApplicationEvent)
        self.assertIsInstance(outcome, EchoOutcome)
        self.assertEqual(self.sink.events, [outcome])
        self.assertNotIn("ciphertext", repr(outcome))
        await asyncio.sleep(.1)
        row = await self.driver.service.inspect(self.driver.local_id)
        self.assertEqual((row.state, row.server_message_id), (OutboxState.STORED, outcome.server_message_id))
        self.assertNotIn(self.driver.local_id, self.driver.service._timers)

    async def test_failed_echo_transaction_is_reported_and_same_echo_can_retry_without_crypto(self):
        with patch.object(OutboxRepository, "confirm_echo", side_effect=LocalDatabaseError("private storage error")):
            outcome = await self.driver.service.accept_echo(self.frame)
        self.assertEqual(outcome.status, EchoStatus.STORAGE_FAILED)
        self.assertEqual((await self.driver.service.inspect(self.driver.local_id)).state, OutboxState.SENDING)
        self.assertEqual((await self.driver.service.accept_echo(self.frame)).status, EchoStatus.CONFIRMED)
        self.assertEqual(self.driver.messenger.encryptions, 1)
        self.assertEqual(len(self.driver.messenger.sent), 1)
        self.assertEqual(self.driver.messenger.replayed, [])

    async def test_old_login_or_foreign_server_stamp_is_rejected_before_db(self):
        from client.domain.context import AccountScope

        origins = (replace(self.driver.context, login_id=str(uuid.uuid4())),
                   replace(self.driver.context, scope=AccountScope("https://other.example.test", self.driver.context.scope.account_id)))
        with patch.object(OutboxRepository, "confirm_echo", side_effect=AssertionError("stale Echo touched DB")):
            for origin in origins:
                with self.assertRaises(StaleOperationError):
                    await self.driver.service.accept_echo(FrameReceived(origin, self.raw))
        self.assertEqual(self.sink.events, [])

    async def test_echo_sql_runs_off_application_loop(self):
        original = OutboxRepository.confirm_echo
        threads = []

        def record(repository, *args):
            threads.append(threading.get_ident())
            return original(repository, *args)

        with patch.object(OutboxRepository, "confirm_echo", record):
            await self.driver.service.accept_echo(self.frame)
        self.assertTrue(threads)
        self.assertNotIn(threading.get_ident(), threads)

    async def test_account_change_during_commit_never_publishes_old_result_into_new_login(self):
        original = OutboxRepository.confirm_echo
        started, release = asyncio.Event(), threading.Event()
        loop = asyncio.get_running_loop()

        def delayed(repository, *args):
            loop.call_soon_threadsafe(started.set)
            if not release.wait(2):
                raise RuntimeError("fixture not released")
            return original(repository, *args)

        with patch.object(OutboxRepository, "confirm_echo", delayed):
            task = asyncio.create_task(self.driver.service.accept_echo(self.frame))
            try:
                await asyncio.wait_for(started.wait(), 1)
                self.driver.current = False
            finally:
                release.set()
            with self.assertRaises(StaleOperationError):
                await task
        self.assertEqual(self.sink.events, [])
        self.assertEqual(self.driver.repository.get(self.driver.local_id, self.driver.context.device_id).state, OutboxState.STORED)

    async def test_notice_delivery_failure_retains_committed_state_and_safe_error_text(self):
        class BrokenSink:
            def publish(self, event):
                raise RuntimeError("private consumer error")

        self.driver.service._echo_sink = BrokenSink()
        with self.assertRaises(ApplicationContractError) as caught:
            await self.driver.service.accept_echo(self.frame)
        self.assertNotIn("private consumer", str(caught.exception))
        self.assertEqual((await self.driver.service.inspect(self.driver.local_id)).state, OutboxState.STORED)

    async def test_late_matching_echo_of_unknown_send_stops_retrying(self):
        self.driver.repository.mark_unknown(self.driver.local_id, self.driver.context.device_id, 1)
        await self.driver.service.accept_echo(self.frame)
        result = await self.driver.service.retry(self.driver.local_id)
        self.assertEqual((result.status, result.state), (SendStatus.TERMINAL, OutboxState.STORED))
        self.assertEqual(self.driver.messenger.encryptions, 1)
        self.assertEqual(self.driver.messenger.replayed, [])
