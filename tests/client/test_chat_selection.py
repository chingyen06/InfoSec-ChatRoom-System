"""Real Tk/crypto under controlled delays; selection is not a runtime stop."""

import asyncio
import threading
import unittest
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from client.application.auth import AuthenticatedResult, AuthenticationRequired
from client.application.browser import ChatAction, MessageContent
from client.application.lifecycle import ContentStatus
from client.storage.outbox import OutboxRepository
from client.ui.chat_state import UiChatReply
from client.ui.worker import Reply, error_notice
from tests.client.test_chat_ui import ChatUiFixture
from tests.client.test_messages import BOB
from tests.client.test_schema_v2 import PEER_DEVICE


class Gate:
    def __init__(self):
        self.entered, self.release = threading.Event(), threading.Event()
        self.calls = 0

    def wait(self):
        self.calls += 1
        self.entered.set()
        if not self.release.wait(10):
            raise RuntimeError("Synthetic test delay was not released")


class ChatSelectionTests(ChatUiFixture, unittest.TestCase):
    def adapter(self):
        return self.operation(lambda app: _value(app.security.adapters[-1]))

    def bridge(self):
        return self.operation(lambda app: _value(app._messaging._run.handshake._bridge))

    @contextmanager
    def blocked_adapter(self, core, method):
        original, gate = getattr(core, method), Gate()

        def blocked(*args, **kwargs):
            gate.wait()
            return original(*args, **kwargs)

        try:
            with patch.object(core, method, new=blocked):
                yield gate
        finally:
            gate.release.set()

    def edit_search(self):
        for query in ("b", "bo", "carol", "bob"):
            self.window.peer_username.set(query)
            self.root.update()
        self.operation(lambda app: asyncio.sleep(0))

    def choose_bob(self):
        w = self.window
        w.peer_username.set("bob")
        w.find_peer()
        self.pump(lambda: bool(w.peer_devices.get_children()))
        w.peer_devices.selection_set(PEER_DEVICE)
        w.open_button.invoke()
        self.pump(lambda: w.selected_peer == BOB and w.chat.active_session(BOB, PEER_DEVICE) is not None)
        self.root.update()

    def test_search_during_real_encryption_keeps_runtime_and_finishes_once(self):
        self.ready()
        core, bridge = self.adapter(), self.bridge()
        epoch, runtime = self.window._chat_epoch, self.window.chat.runtime_id
        with self.blocked_adapter(core, "encrypt_for_peer") as gate:
            identifier = self.send("selection encryption probe")
            self.assertTrue(gate.entered.wait(3))
            self.edit_search()
            self.assertIn("send", self.window._chat_busy)
            self.assertEqual((self.window._chat_epoch, self.window.chat.runtime_id), (epoch, runtime))
            self.assertFalse(bridge._closed)
            gate.release.set()
            self.pump(lambda: identifier in self.window._confirmed and "send" not in self.window._chat_busy)
            self.assertEqual(gate.calls, 1)
        self.assertNotIn("selection encryption probe", self.window.details.get())
        self.assertEqual(self.window.outbox_tree.selection(), ())
        self.choose_bob()
        second = self.send("same runtime remains usable")
        self.pump(lambda: second in self.window._confirmed)
        self.assertFalse(bridge._closed)
        self.assertEqual(core.get_session_info(next(iter(self.window.chat.sessions))).sent_count, 2)

    def test_search_after_encryption_during_save_does_not_abandon_the_send(self):
        self.ready()
        core, bridge, gate = self.adapter(), self.bridge(), Gate()
        original = OutboxRepository.enqueue

        def blocked(repository, *args, **kwargs):
            gate.wait()
            return original(repository, *args, **kwargs)

        try:
            with patch.object(OutboxRepository, "enqueue", new=blocked):
                identifier = self.send("selection persistence probe")
                self.assertTrue(gate.entered.wait(3))
                self.edit_search()
                self.assertIn("send", self.window._chat_busy)
                gate.release.set()
                self.pump(lambda: identifier in self.window._confirmed and "send" not in self.window._chat_busy)
        finally:
            gate.release.set()
        self.assertEqual(gate.calls, 1)
        self.assertFalse(bridge._closed)
        self.assertEqual(core.get_session_info(next(iter(self.window.chat.sessions))).sent_count, 1)

    def test_search_during_handshake_does_not_cancel_or_retarget_it(self):
        self.login()
        core, bridge = self.adapter(), self.bridge()
        with self.blocked_adapter(core, "start_handshake") as gate:
            self.window.handshake_button.invoke()
            self.assertTrue(gate.entered.wait(3))
            self.edit_search()
            self.assertIn("handshake", self.window._chat_busy)
            self.assertFalse(bridge._closed)
            gate.release.set()
            self.pump(lambda: self.window.chat.active_session(BOB, PEER_DEVICE) is not None
                      and "handshake" not in self.window._chat_busy)
        self.assertFalse(bridge._closed)
        self.assertIsNone(self.window.peer_result)
        self.assertTrue(self.window.send_button.instate(("disabled",)))

    def test_old_content_cannot_render_after_selection_changes_back_to_same_row(self):
        self.ready()
        self.operation(lambda app: app.peer_send("real current content"))
        self.pump(lambda: bool(self.window.history_rows))
        w = self.window
        message_id = next(iter(w.history_rows))
        stale = Reply("chat_content", UiChatReply(w._chat_epoch,
            AuthenticatedResult(w.session.context, ChatAction(w.chat.runtime_id,
                MessageContent(message_id, ContentStatus.AVAILABLE, b"stale content probe"))),
            context=w.session.context, runtime_id=w.chat.runtime_id, selection_epoch=w._chat_selection_epoch))
        self.edit_search()
        w.message_tabs.select(w.messages_tab)
        w.history_tree.selection_set(message_id)
        w._reply(stale)
        self.assertNotIn("stale content probe", w.details.get())
        self.assertNotIn(message_id, w.chat.text)

    def test_old_recent_history_reply_cannot_refresh_the_new_view(self):
        self.ready()
        w = self.window
        stale = Reply("chat_recent", UiChatReply(w._chat_epoch,
            AuthenticatedResult(w.session.context, SimpleNamespace(fetched=7, inserted=7)),
            context=w.session.context, runtime_id=w.chat.runtime_id, selection_epoch=w._chat_selection_epoch))
        self.edit_search()
        with patch.object(w, "refresh_history") as history, patch.object(w, "refresh_conversations") as conversations:
            w._reply(stale)
        history.assert_not_called()
        conversations.assert_not_called()

    def test_global_login_required_is_not_hidden_by_an_old_selection(self):
        self.ready()
        w = self.window
        stale = Reply("chat_updates", UiChatReply(w._chat_epoch, None,
            error_notice(AuthenticationRequired()), w.session.context, w.chat.runtime_id, w._chat_selection_epoch))
        self.edit_search()
        w._reply(stale)
        self.assertIsNone(w.session)
        self.assertFalse(w.chat.text)

    def test_logout_still_retires_blocked_crypto_and_rejects_old_login_reply(self):
        self.ready()
        core, bridge = self.adapter(), self.bridge()
        w = self.window
        old = Reply("chat_content", UiChatReply(w._chat_epoch, None,
            context=w.session.context, runtime_id=w.chat.runtime_id, selection_epoch=w._chat_selection_epoch))
        with self.blocked_adapter(core, "encrypt_for_peer") as gate:
            self.send("logout selection probe")
            self.assertTrue(gate.entered.wait(3))
            w.logout_button.invoke()
            self.pump(lambda: bridge._closed)
            self.assertIsNone(w.session)
            self.assertFalse(w.chat.text)
            gate.release.set()

            async def logged_out(app):
                while app.harness is not None:
                    await asyncio.sleep(.005)
            self.operation(logged_out)
        self.ready()
        w._reply(old)
        self.assertNotIn("logout selection probe", w.details.get())
        self.assertNotIn("logout selection probe", w.chat.text.values())

    def test_close_during_crypto_stops_the_worker_after_release(self):
        self.ready()
        core = self.adapter()
        with self.blocked_adapter(core, "encrypt_for_peer") as gate:
            self.send("close selection probe")
            self.assertTrue(gate.entered.wait(3))
            self.window.close()
            gate.release.set()
            self.assertTrue(self.worker.join(5))
        self.assertTrue(self.window._closed)

    def test_returning_to_same_query_does_not_accept_an_old_search_reply(self):
        self.login()
        app = self.operation(lambda current: _value(current))
        original, gate = app.find_peer, Gate()

        async def delayed(username):
            gate.entered.set()
            while not gate.release.is_set():
                await asyncio.sleep(.005)
            return await original(username)

        try:
            with patch.object(app, "find_peer", new=delayed):
                self.window.find_peer()
                self.assertTrue(gate.entered.wait(3))
                self.edit_search()
                gate.release.set()
                settled = []
                self.root.after(100, lambda: settled.append(True))
                self.pump(lambda: bool(settled))
                self.assertIsNone(self.window.peer_result)
                self.window.find_peer()
                self.pump(lambda: self.window.peer_result is not None)
        finally:
            gate.release.set()


async def _value(value):
    return value


if __name__ == "__main__":
    unittest.main()
