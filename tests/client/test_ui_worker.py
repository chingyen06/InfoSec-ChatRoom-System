import asyncio
import threading
import time
import unittest

from client.application.auth import AuthenticationRequired, StaleOperationError
from client.transport.http_client import FieldError, HttpResponseError, HttpTransportError
from client.ui.worker import AsyncWorker, error_notice


class FakeApplication:
    def __init__(self):
        self.closed = threading.Event()

    async def logout(self):
        self.closed.set()


class UiWorkerTests(unittest.TestCase):
    def setUp(self):
        self.app = FakeApplication()
        self.worker = AsyncWorker(lambda: self.app)
        self.addCleanup(self.cleanup_worker)

    def cleanup_worker(self):
        self.worker.close()
        self.assertTrue(self.worker.join(5))

    def wait_reply(self):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            replies = self.worker.drain()
            if replies:
                return replies
            time.sleep(.005)
        self.fail("Worker did not reply")

    def test_operations_execute_on_worker_thread(self):
        caller = threading.get_ident()

        async def operation(app):
            return threading.get_ident()

        self.worker.submit("test", operation)
        reply = self.wait_reply()[0]
        self.assertNotEqual(reply.value, caller)

    def test_opt_in_discard_reply_releases_a_polling_latch(self):
        async def stale(app):
            raise StaleOperationError()
        self.worker.submit("chat_updates", stale, report_discard=True)
        reply, = self.wait_reply()
        self.assertTrue(reply.discarded)
        self.assertIsNone(reply.value)
        self.assertIsNone(reply.notice)

    def test_cancel_chat_channels_preserves_independent_directory_work(self):
        entered, cancelled = threading.Event(), threading.Event()
        async def pending(app):
            entered.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()
        async def peer(app):
            return "peer-result"
        self.worker.submit("chat_content", pending)
        self.assertTrue(entered.wait(3))
        self.worker.cancel_channels("chat_")
        self.assertTrue(cancelled.wait(3))
        self.worker.submit("peer", peer)
        self.assertEqual([reply.value for reply in self.wait_reply()], ["peer-result"])

    def test_latest_channel_revision_discards_already_queued_reply(self):
        first_done = threading.Event()

        async def first(app):
            first_done.set()
            return "old"

        async def second(app):
            return "current"

        self.worker.submit("peer", first)
        self.assertTrue(first_done.wait(3))
        self.worker.submit("peer", second)
        self.assertEqual([reply.value for reply in self.wait_reply()], ["current"])

    def test_reset_cancels_pending_work_and_discards_old_epoch_replies(self):
        started, cancelled = threading.Event(), threading.Event()

        async def pending(app):
            started.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        self.worker.submit("history", pending)
        self.assertTrue(started.wait(3))
        self.worker.reset()
        self.assertTrue(cancelled.wait(3))

        async def current(app):
            return "new-login"

        self.worker.submit("login", current)
        self.assertEqual([reply.value for reply in self.wait_reply()], ["new-login"])

    def test_error_replies_contain_only_fixed_display_text(self):
        async def rejected(app):
            raise HttpResponseError(422, "private-password", (FieldError(("body", "password"), "private-password", "private"),))

        self.worker.submit("login", rejected)
        reply = self.wait_reply()[0]
        self.assertIsNone(reply.value)
        self.assertNotIn("private", reply.notice.text)
        self.assertTrue(error_notice(AuthenticationRequired()).login_required)
        for error in (RuntimeError("private"), HttpTransportError("network"), HttpResponseError(500, "private", ())):
            self.assertNotIn("private", error_notice(error).text)

    def test_close_releases_worker_and_prevents_new_submissions(self):
        self.worker.close()
        self.assertTrue(self.worker.join(5))
        self.assertTrue(self.app.closed.is_set())

        async def should_not_run(app):
            self.fail("Closed worker accepted new work")

        self.worker.submit("login", should_not_run)
        self.assertEqual(self.worker.drain(), [])


if __name__ == "__main__":
    unittest.main()
