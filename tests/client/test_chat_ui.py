"""Real Tk controls, real crypto, offline wires and independent fixture keys."""

import base64
import gc
import json
import tempfile
import time
import unittest
import uuid
from contextlib import closing
from dataclasses import replace
from unittest.mock import patch

from client.application.auth import AuthenticatedResult
from client.application.browser import ChatAction, MessageContent
from client.application.events import FrameReceived
from client.application.handshake_events import HandshakeFailure, HandshakeIssue
from client.application.lifecycle import ContentStatus
from client.application.messaging_events import RemoteNotice
from client.config import ClientSettings
from client.domain.receiving import ReceiveStatus
from client.storage.migrations import LocalDatabaseError
from client.storage.receiving import ReceiveRepository
from client.ui.chat_state import UiChatReply
from client.ui.window import BrowserWindow
from client.ui.worker import AsyncWorker, Reply
from tests.client.chat_fixtures import ChatApplication
from tests.client.test_messages import BOB
from tests.client.test_messaging_bridge_protocol import relay
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER


class ChatUiFixture:
    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError:
            self.skipTest("Tk display unavailable")
        self.root.withdraw()
        self.root.attributes("-alpha", 0.0)
        self.errors = []
        self.root.report_callback_exception = lambda *error: self.errors.append(error)
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-chat-ui-")
        settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.temporary.name)
        self.worker = AsyncWorker(lambda: ChatApplication(settings))
        self.window = BrowserWindow(self.root, self.worker, SERVER)
        self.root.deiconify()
        self.root.update()
        self.addCleanup(self.cleanup)

    def cleanup(self):
        self.window.close()
        self.assertTrue(self.worker.join(5))
        self.temporary.cleanup()
        self.assertEqual(self.errors, [])
        # Repeated Tk roots form widget/callback cycles. Release them on the
        # owning thread before a later SQLite worker can trigger cyclic GC.
        self.window = self.root = None
        gc.collect()

    def pump(self, predicate):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            self.root.update()
            if predicate():
                return
            time.sleep(.005)
        self.fail(self.window.status.get() + " / " + self.window.connection_status.get())

    def operation(self, operation):
        result = []
        async def run(app):
            try:
                result.append((True, await operation(app)))
            except Exception as error:
                result.append((False, error))
        self.worker.submit("fixture", run)
        self.pump(lambda: bool(result))
        if not result[0][0]:
            raise result[0][1]
        return result[0][1]

    def login(self):
        w = self.window
        w.username.set("alice")
        w.password.set("fixture-password")
        w.login_button.invoke()
        self.pump(lambda: w.session is not None)
        w.initialize_button.invoke()
        self.pump(lambda: w.session.context.device_id == DEVICE)
        w.connect_button.invoke()
        self.pump(lambda: w._chat_connected)
        w.peer_username.set("bob")
        w.find_peer()
        self.pump(lambda: bool(w.peer_devices.get_children()))
        w.peer_devices.selection_set(PEER_DEVICE)
        w.open_button.invoke()
        self.pump(lambda: w.selected_peer == BOB and w.conversation_tree.exists(BOB))

    def ready(self):
        self.login()
        self.window.handshake_button.invoke()
        self.pump(lambda: self.window.chat.active_session(BOB, PEER_DEVICE) is not None)

    def send(self, text):
        w = self.window
        w.message_input.insert("1.0", text)
        w._chat_controls()
        self.assertFalse(w.send_button.instate(("disabled",)))
        w.send_button.invoke()
        self.pump(lambda: bool(w.outbox_tree.get_children()))
        return w.outbox_tree.get_children()[0]

class ChatUiTests(ChatUiFixture, unittest.TestCase):
    def test_pasted_chinese_enables_send_and_enter_does_not_send_during_text_input(self):
        self.ready()
        field = self.window.message_input
        field.insert("1.0", "中文貼上，不直接送出")
        self.pump(lambda: not self.window.send_button.instate(("disabled",)))
        field.focus_force()
        field.mark_set("insert", "end-1c")
        field.event_generate("<Return>")
        self.root.update()
        self.assertEqual(field.get("1.0", "end-1c"), "中文貼上，不直接送出\n")
        self.assertEqual(self.window.outbox_tree.get_children(), ())
        self.window.send_button.invoke()
        self.pump(lambda: bool(self.window.outbox_tree.get_children()))

    def test_real_controls_handshake_send_echo_and_incoming_plaintext(self):
        self.ready()
        local_id = self.send("你好，Bob")
        self.pump(lambda: "伺服器已儲存" in self.window.outbox_tree.set(local_id, "狀態"))
        self.assertIn("非已讀", self.window.outbox_tree.set(local_id, "狀態"))
        async def peer_received(app):
            from client.application.messaging_events import PlaintextReceived
            return [event.plaintext for event in app.harness.sinks[1].events if isinstance(event, PlaintextReceived)]
        self.assertIn("你好，Bob".encode(), self.operation(peer_received))
        self.operation(lambda app: app.peer_send("Alice，收到訊息"))
        self.pump(lambda: "Alice，收到訊息" in self.window.chat.text.values())
        self.pump(lambda: any("Alice，收到訊息" in self.window.history_tree.set(mid, "類型")
                              for mid in self.window.history_tree.get_children()))
        mid = next(mid for mid, text in self.window.chat.text.items() if text == "Alice，收到訊息")
        self.window.message_tabs.select(self.window.messages_tab)
        self.window.history_tree.selection_set(mid)
        self.pump(lambda: "Alice，收到訊息" in self.window.details.get())
        async def stored(app):
            with closing(app._database.connect()) as db:
                return [tuple(row) for row in db.execute("SELECT is_read FROM message_states")], app._database.path.read_bytes()
        flags, raw = self.operation(stored)
        self.assertTrue(flags)
        self.assertTrue(all(flag == (0,) for flag in flags))
        self.assertNotIn("你好，Bob".encode(), raw)
        self.assertNotIn("Alice，收到訊息".encode(), raw)

    def test_unknown_send_retry_uses_original_encrypted_frame(self):
        self.ready()
        async def fail(app):
            app.wires[-1].fail_type = "message"
        self.operation(fail)
        local_id = self.send("重試的原始內容")
        self.pump(lambda: self.window.outbox_tree.set(local_id, "狀態") == "結果不明")
        self.window.outbox_tree.selection_set(local_id)
        self.window.select_outbox()
        self.assertTrue(self.window.retry_send_button.instate(("disabled",)))
        async def release(app):
            app.wires[-1].fail_type = None
        self.operation(release)
        self.window.handshake_button.invoke()
        self.pump(lambda: self.window.chat.active_session(BOB, PEER_DEVICE) is not None)
        self.pump(lambda: not self.window.retry_send_button.instate(("disabled",)))
        self.window.retry_send_button.invoke()
        self.pump(lambda: "伺服器已儲存" in self.window.outbox_tree.set(local_id, "狀態"))
        async def attempts(app):
            return app.wires[-1].attempts
        sent = self.operation(attempts)
        self.assertEqual(len(sent), 2)
        self.assertEqual(sent[0], sent[1])

    def test_transport_ack_does_not_enable_sending(self):
        self.login()
        async def disconnect_peer(app):
            app.wires[-1].peer = None
        self.operation(disconnect_peer)
        self.window.handshake_button.invoke()
        self.pump(lambda: "handshake" not in self.window._chat_busy)
        event = RemoteNotice(self.window.session.context, "key_exchange_ack", None, None, None)
        self.window._chat_event(event)
        self.window.message_input.insert("1.0", "尚未確認")
        self.window._chat_controls()
        self.assertIsNone(self.window.chat.active_session(BOB, PEER_DEVICE))
        self.assertTrue(self.window.send_button.instate(("disabled",)))
        self.assertIn("安全確認", self.window.status.get())

    def test_prepare_receive_control_does_not_enable_send_until_handshake(self):
        self.login()
        self.window.prepare_button.invoke()
        self.pump(lambda: "已核對信任並準備接收" in self.window.status.get())
        self.assertIsNone(self.window.chat.active_session(BOB, PEER_DEVICE))
        self.window.message_input.insert("1.0", "still requires a confirmed session")
        self.window._chat_controls()
        self.assertTrue(self.window.send_button.instate(("disabled",)))
        self.window.handshake_button.invoke()
        self.pump(lambda: self.window.chat.active_session(BOB, PEER_DEVICE) is not None)

    def test_server_offline_error_remains_visible_after_timeout_and_ack(self):
        self.login()
        w = self.window
        w._chat_event(HandshakeIssue(w.session.context, HandshakeFailure.PEER_UNAVAILABLE))
        w._chat_event(RemoteNotice(w.session.context, "error", None, None, "device_offline"))
        self.assertIn("device_offline", w.status.get())
        self.assertIn("裝置 ID", w.status.get())
        w._chat_event(HandshakeIssue(w.session.context, HandshakeFailure.TIMEOUT))
        w._chat_event(RemoteNotice(w.session.context, "key_exchange_ack", None, None, None))
        self.assertIn("device_offline", w.transport_notice.get())
        self.assertTrue(w.transport_notice_entry.instate(("readonly",)))
        self.assertIsNone(w.chat.active_session(BOB, PEER_DEVICE))
        w.message_input.insert("1.0", "not ready")
        w._chat_controls()
        self.assertTrue(w.send_button.instate(("disabled",)))

    def test_server_error_display_does_not_expose_unknown_code_or_revoke_local_session(self):
        self.ready()
        w = self.window
        session = w.chat.active_session(BOB, PEER_DEVICE)
        for code in ("identity_mismatch", "invalid_message", "unknown_session", "device_revoked"):
            w._chat_event(RemoteNotice(w.session.context, "error", None, None, code))
            self.assertIn(code, w.transport_notice.get())
            self.assertEqual(w.chat.active_session(BOB, PEER_DEVICE), session)
        w._chat_event(RemoteNotice(w.session.context, "error", None, None, "untrusted-remote-text"))
        self.assertNotIn("untrusted-remote-text", w.status.get() + w.transport_notice.get())
        self.assertIn("未識別", w.transport_notice.get())

    def test_logout_clears_previous_transport_diagnostic(self):
        self.login()
        w = self.window
        w._chat_event(RemoteNotice(w.session.context, "error", None, None, "device_not_found"))
        w.logout_button.invoke()
        self.pump(lambda: w.session is None)
        self.assertEqual(w.transport_notice.get(), "最近傳輸錯誤：無。")

    def test_current_local_device_is_visible_first_among_same_named_older_devices(self):
        self.login()
        w = self.window
        self.pump(lambda: bool(w._own_candidates))
        current = replace(next(item for item in w._own_candidates if item.device_id == DEVICE), name="同名裝置")
        older = replace(current, device_id=str(uuid.uuid4()))
        w._own_candidates = (older, current)
        w.own_devices.selection_remove(*w.own_devices.selection())
        w._fill_devices(w.own_devices, w._own_candidates)
        self.assertEqual(w.own_devices.get_children()[0], DEVICE)
        self.assertEqual(w.own_devices.selection(), (DEVICE,))
        self.assertEqual(w.own_devices.set(DEVICE, "本機"), "目前本機")
        w.own_devices.selection_set(older.device_id)
        w.show_device_info(w.own_devices)
        info = w._device_info_dialog
        self.assertEqual((info.local_id.get(), info.selected_id.get()), (DEVICE, older.device_id))
        w._fill_devices(w.own_devices, w._own_candidates)
        self.assertEqual(w.own_devices.selection(), (older.device_id,))
        w.logout_button.invoke()
        self.assertTrue(info.closed)

    def test_public_device_info_copies_complete_id_without_interrupting_active_session(self):
        from client.ui.clipboard import decode
        self.ready()
        w = self.window
        context = w.session.context
        session = w.chat.active_session(BOB, PEER_DEVICE)
        self.assertEqual(w.peer_devices.set(PEER_DEVICE, "裝置 ID"), PEER_DEVICE)
        w.peer_devices.focus_force()
        w.peer_devices.event_generate("<Return>")
        self.root.update()
        info = w._device_info_dialog
        self.assertEqual((info.local_id.get(), info.selected_id.get()), (DEVICE, PEER_DEVICE))
        field = info.entries[1]
        field.focus_force()
        field.event_generate("<Control-a>")
        field.event_generate("<Control-c>")
        self.root.update()
        self.assertEqual(decode(self.root.clipboard_get())[0], PEER_DEVICE)
        info.close_button.invoke()
        self.assertEqual(w.session.context, context)
        self.assertTrue(w._chat_connected)
        self.assertEqual(w.chat.active_session(BOB, PEER_DEVICE), session)

    def test_post_crypto_save_failure_retry_button_saves_without_redecrypting(self):
        self.ready()
        with patch.object(ReceiveRepository, "complete", side_effect=LocalDatabaseError("fixture")):
            self.operation(lambda app: app.peer_send("保存後才交付"))
            self.pump(lambda: ReceiveStatus.STATE_SAVE_FAILED in self.window.chat.receive_status.values())
        mid = next(mid for mid, status in self.window.chat.receive_status.items() if status == ReceiveStatus.STATE_SAVE_FAILED)
        self.pump(lambda: self.window.history_tree.exists(mid))
        self.window.message_tabs.select(self.window.messages_tab)
        self.window.history_tree.selection_set(mid)
        self.pump(lambda: not self.window.retry_receive_button.instate(("disabled",)))
        async def adapter(app):
            return app.security.adapters[-1]
        core = self.operation(adapter)
        with patch.object(core, "receive_frame", side_effect=AssertionError("must not decrypt twice")):
            self.window.retry_receive_button.invoke()
            self.pump(lambda: self.window.chat.text.get(mid) == "保存後才交付")

    def test_runtime_stop_and_logout_clear_text_and_reject_old_replies(self):
        self.ready()
        self.operation(lambda app: app.peer_send("應被清除的明文"))
        self.pump(lambda: bool(self.window.chat.text))
        context = self.window.session.context
        epoch, runtime = self.window._chat_epoch, self.window.chat.runtime_id
        self.window.message_input.insert("1.0", "尚未送出")
        stale = Reply("chat_content", UiChatReply(epoch, AuthenticatedResult(context,
                      ChatAction(runtime, MessageContent("old", ContentStatus.AVAILABLE, b"stale-secret")))))
        self.window.stop_button.invoke()
        self.assertEqual(self.window.chat.text, {})
        self.assertEqual(self.window.message_input.get("1.0", "end-1c"), "")
        self.window._reply(stale)
        self.assertNotIn("stale-secret", self.window.details.get())
        self.window.logout_button.invoke()
        self.assertIsNone(self.window.session)
        self.assertEqual(self.window.chat.text, {})
        self.assertNotIn("應被清除", self.window.details.get())

    def test_ciphertext_save_failure_can_be_retried_without_a_history_row(self):
        self.ready()
        with patch.object(ReceiveRepository, "stage", side_effect=LocalDatabaseError("fixture")):
            self.operation(lambda app: app.peer_send("密文先保存"))
            self.pump(lambda: ReceiveStatus.PENDING_SAVE_FAILED in self.window.chat.receive_status.values())
        mid = next(mid for mid, status in self.window.chat.receive_status.items() if status == ReceiveStatus.PENDING_SAVE_FAILED)
        self.assertFalse(self.window.history_tree.exists(mid))
        self.window.message_tabs.select(self.window.receive_tab)
        self.window.receive_tree.selection_set(mid)
        self.pump(lambda: not self.window.retry_receive_button.instate(("disabled",)))
        self.window.retry_receive_button.invoke()
        self.pump(lambda: self.window.chat.text.get(mid) == "密文先保存")

    def test_invalid_signature_is_visible_and_never_displays_plaintext(self):
        self.ready()
        async def corrupt(app):
            from tests.client.test_messages import ALICE
            session = next(session for session in app._messaging.session_snapshots() if session.state == "active")
            frame = await app.harness.b.prepare_message(session_id=session.session_id, peer_user_id=ALICE,
                                                        peer_device_id=DEVICE, plaintext=b"rejected-secret")
            raw = json.loads(relay(app.harness.b.context, frame.raw_frame))
            raw["data"]["signature"] = base64.b64encode(bytes(64)).decode()
            await app.wires[-1].queue.put(FrameReceived(app._auth.current_session.context.stamp, json.dumps(raw)))
        self.operation(corrupt)
        self.pump(lambda: ReceiveStatus.REJECTED in self.window.chat.receive_status.values())
        self.assertNotIn("rejected-secret", self.window.chat.text.values())
        mid = next(mid for mid, status in self.window.chat.receive_status.items() if status == ReceiveStatus.REJECTED)
        self.assertIn("驗證失敗", self.window.receive_tree.set(mid, "狀態"))

    def test_reconnect_history_shows_missing_keys_instead_of_old_plaintext(self):
        self.ready()
        self.operation(lambda app: app.peer_send("不得跨會話保留"))
        self.pump(lambda: "不得跨會話保留" in self.window.chat.text.values())
        mid = next(mid for mid, text in self.window.chat.text.items() if text == "不得跨會話保留")
        self.pump(lambda: self.window.history_tree.exists(mid))
        self.window.stop_button.invoke()
        self.pump(lambda: "尚未啟動連線" in self.window.connection_status.get())
        self.window.connect_button.invoke()
        self.pump(lambda: self.window._chat_connected)
        self.window.message_tabs.select(self.window.messages_tab)
        self.window.history_tree.selection_set(mid)
        self.window.select_message()
        self.pump(lambda: "缺少可用金鑰" in self.window.details.get())
        self.assertNotIn("不得跨會話保留", self.window.details.get())
        self.assertEqual(self.window.chat.text, {})

    def test_authoritative_expiration_clears_the_window_and_does_not_stall_polling(self):
        self.ready()
        self.window.message_input.insert("1.0", "過期時清除")
        async def expire(app):
            app._auth.require_reauthentication(app._auth.current_session.context.stamp)
        self.operation(expire)
        self.pump(lambda: self.window.session is None)
        self.assertEqual(self.window.message_input.get("1.0", "end-1c"), "")
        self.assertFalse(self.window._chat_poll_pending)
        self.assertIn("重新登入", self.window.status.get())

    def test_runtime_and_scope_mismatch_do_not_render_content(self):
        self.ready()
        context = self.window.session.context
        for stamp, runtime in ((context, "old-runtime"), (replace(context, login_id=str(uuid.uuid4())), self.window.chat.runtime_id)):
            reply = Reply("chat_content", UiChatReply(self.window._chat_epoch, AuthenticatedResult(stamp,
                          ChatAction(runtime, MessageContent("old", ContentStatus.AVAILABLE, b"foreign-secret")))))
            self.window._reply(reply)
        self.assertNotIn("foreign-secret", self.window.details.get())
        self.assertNotIn("foreign-secret", self.window.chat.text.values())

    def test_all_chat_controls_fit_minimum_window(self):
        self.ready()
        self.root.geometry("920x680")
        self.root.update()
        for control in (self.window.send_button, self.window.message_input, self.window.handshake_button,
                        self.window.connect_button, self.window.recent_button, self.window.details_widget):
            self.assertGreater(control.winfo_height(), 10)
            self.assertLessEqual(control.winfo_rooty() + control.winfo_height(), self.root.winfo_rooty() + 680,
                                 f"{control}: y={control.winfo_rooty()} h={control.winfo_height()} parent={control.master.winfo_geometry()}")
            self.assertLessEqual(control.winfo_rootx() + control.winfo_width(), self.root.winfo_rootx() + 920)
        # The minimum size must expose a heading and one complete message row.
        self.assertGreaterEqual(self.window.history_tree.winfo_height(), 57, str([
            (str(widget), widget.winfo_geometry(), widget.winfo_reqheight(), widget.winfo_ismapped())
            for widget in (self.root, self.window.body, self.window.workspace,
                           self.window.peer_devices.master.master.master, self.window.message_tabs,
                           self.window.message_tabs.master, self.window.history_tree, self.window.message_input)]))
