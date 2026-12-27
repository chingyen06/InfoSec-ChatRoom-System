import asyncio
import gc
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from client.application.browser_demo import BOB, DEMO_SERVER, PEER_DEVICE, demo_application
from client.ui.worker import AsyncWorker


class UiWindowTests(unittest.TestCase):
    def setUp(self):
        try:
            import tkinter as tk
        except ImportError:
            self.skipTest("Tkinter is not installed")
        try:
            self.root = tk.Tk()
        except tk.TclError as error:
            # Tk/display availability varies on headless CI; this environment
            # must actually run these tests to validate the desktop interface.
            self.skipTest("Tk display unavailable: " + type(error).__name__)
        self.root.withdraw()
        self.root.attributes("-alpha", 0.0)
        self.tk_errors = []
        self.root.report_callback_exception = lambda *error: self.tk_errors.append(error)
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-ui-window-")
        self.worker = AsyncWorker(lambda: demo_application(Path(self.temporary.name)))
        from client.ui.window import BrowserWindow
        self.window = BrowserWindow(self.root, self.worker, DEMO_SERVER, demo=True)
        self.root.deiconify()
        self.root.update()
        self.addCleanup(self.cleanup_window)

    def cleanup_window(self):
        self.window.close()
        self.assertTrue(self.worker.join(5))
        self.temporary.cleanup()
        self.assertEqual(self.tk_errors, [], "A Tk callback failed")
        self.window = self.root = None
        gc.collect()

    def pump_until(self, condition):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            self.root.update()
            if condition():
                return
            time.sleep(.005)
        self.fail("UI did not reach the expected state: " + self.window.status.get())

    def login(self):
        self.window.username.set("alice")
        self.window.password.set("demo1234")
        self.window.login_button.invoke()
        self.assertEqual(self.window.password.get(), "")
        self.pump_until(lambda: self.window.session is not None and bool(self.window.conversation_tree.get_children()))

    def test_login_history_pagination_and_logout_through_real_tk_controls(self):
        self.login()
        self.assertEqual(self.window.conversation_tree.set(BOB, "對象"), "bob")
        self.window.conversation_tree.selection_set(BOB)
        self.pump_until(lambda: len(self.window.history_tree.get_children()) == 3)
        self.assertFalse(self.window.older_button.instate(("disabled",)))
        self.window.older_button.invoke()
        self.pump_until(lambda: len(self.window.history_tree.get_children()) == 6)
        self.window.older_button.invoke()
        self.pump_until(lambda: len(self.window.history_tree.get_children()) == 7)
        self.assertTrue(self.window.older_button.instate(("disabled",)))
        self.assertTrue(self.window.send_button.instate(("disabled",)))
        first_id = self.window.history_tree.get_children()[0]
        self.window.history_tree.selection_set(first_id)
        self.pump_until(lambda: first_id in self.window.details.get())
        self.assertIn("未驗證", self.window.details.get())
        self.assertNotIn("offline-fixture", self.window.details.get())
        self.window.logout_button.invoke()
        self.assertIsNone(self.window.session)
        self.assertEqual(self.window.history_tree.get_children(), ())
        self.assertEqual(self.window.conversation_tree.get_children(), ())
        self.assertEqual(self.window.password.get(), "")

    def test_search_open_conversation_and_own_revoked_device_display(self):
        self.login()
        self.window.peer_username.set("missing")
        self.window.find_peer()
        self.pump_until(lambda: self.window.peer_result is not None)
        self.assertIn("找不到", self.window.peer_status.get())
        self.assertTrue(self.window.open_button.instate(("disabled",)))
        self.window.peer_username.set("bob")
        self.window.find_peer()
        self.pump_until(lambda: bool(self.window.peer_devices.get_children()))
        row = self.window.peer_devices.item(self.window.peer_devices.get_children()[0], "values")
        self.assertEqual(row[1:], ("有效", "待驗證", PEER_DEVICE))
        self.window.peer_username.set("new-query")
        self.assertIsNone(self.window.peer_result)
        self.assertTrue(self.window.open_button.instate(("disabled",)))
        self.window.peer_username.set("bob")
        self.window.find_peer()
        self.pump_until(lambda: self.window.peer_result is not None)
        self.window.open_button.invoke()
        self.pump_until(lambda: self.window.selected_peer == BOB and bool(self.window.history_tree.get_children()))
        self.window.refresh_devices()
        self.pump_until(lambda: len(self.window.own_devices.get_children()) == 2)
        statuses = [self.window.own_devices.item(item, "values")[1] for item in self.window.own_devices.get_children()]
        self.assertEqual(statuses, ["有效", "已撤銷"])

    def test_invalid_password_and_registration_remain_on_login_screen(self):
        self.window.password.set("wrong-password")
        self.window.login_button.invoke()
        self.pump_until(lambda: not self.window.login_button.instate(("disabled",)))
        self.assertIsNone(self.window.session)
        self.assertIn("帳號或密碼錯誤", self.window.status.get())
        self.assertNotIn("wrong-password", self.window.status.get())
        self.window.username.set("carol")
        self.window.password.set("demo1234")
        self.window.register_button.invoke()
        self.pump_until(lambda: "註冊成功" in self.window.status.get())
        self.assertIsNone(self.window.session)
        self.window.password.set("demo1234")
        self.window.login_button.invoke()
        self.pump_until(lambda: self.window.session is not None)
        self.assertEqual(self.window.session.username, "carol")
        self.window.peer_username.set("carol")
        self.window.find_peer()
        self.pump_until(lambda: self.window.peer_result is not None)
        self.assertIn("沒有有效裝置", self.window.peer_status.get())
        self.assertFalse(self.window.open_button.instate(("disabled",)))

    def test_slow_login_keeps_tk_event_loop_responsive_and_logout_clears_it(self):
        async def delayed(app):
            await asyncio.sleep(.15)
            return await app.login(DEMO_SERVER, "alice", "demo1234")

        self.worker.submit("login", delayed)
        ticks = []
        self.root.after(10, lambda: ticks.append(True))
        self.pump_until(lambda: bool(ticks))
        self.assertIsNone(self.window.session)
        self.window.logout()
        deadline = time.monotonic() + .25
        while time.monotonic() < deadline:
            self.root.update()
            time.sleep(.005)
        self.assertIsNone(self.window.session)
        self.assertEqual(self.window.history_tree.get_children(), ())

    def test_required_controls_fit_the_window(self):
        self.login()
        for widget in (self.window.login_frame, self.window.workspace):
            self.assertGreater(widget.winfo_reqwidth(), 0)
        for geometry in ("1100x780", "920x680"):
            with self.subTest(geometry=geometry):
                self.root.geometry(geometry)
                self.root.update()
                for widget in (self.window.send_button, self.window.older_button, self.window.open_button):
                    self.assertGreater(widget.winfo_width(), 10)
                    self.assertLessEqual(widget.winfo_rootx() + widget.winfo_width(), self.root.winfo_rootx() + self.root.winfo_width())
                    self.assertLessEqual(widget.winfo_rooty() + widget.winfo_height(), self.root.winfo_rooty() + self.root.winfo_height())

    def test_initialization_without_secure_provider_stays_unready_and_resets_on_logout(self):
        self.login()
        self.window.initialize_button.invoke()
        self.pump_until(lambda: not self.window.initialize_button.instate(("disabled",)))
        self.assertEqual(self.window.device_status.get(), "安全金鑰儲存尚未設定，裝置未就緒。")
        self.assertIsNone(self.window.session.context.device_id)
        self.assertTrue(self.window.send_button.instate(("disabled",)))
        self.window.logout_button.invoke()
        self.assertEqual(self.window.device_status.get(), "本機裝置尚未初始化。")
        self.assertIsNone(self.window.session)

    def test_initialization_network_failure_retires_old_ui_binding_and_allows_later_replies(self):
        from client.application.browser import BrowserApplication, SessionView
        from client.transport.http_client import HttpTransportError
        from tests.client.test_schema_v2 import DEVICE

        self.login()
        self.window.session = SessionView(replace(self.window.session.context, device_id=DEVICE), "alice")

        async def failing(app):
            session = app._auth.current_session
            app._auth.bind_device(session.context.stamp, DEVICE)
            app._auth.bind_device(app._auth.current_session.context.stamp, None)
            raise HttpTransportError("timeout")

        with patch.object(BrowserApplication, "initialize_device", failing):
            self.window.initialize_button.invoke()
            self.pump_until(lambda: not self.window.initialize_button.instate(("disabled",)))
        self.assertIsNone(self.window.session.context.device_id)
        self.assertIn("連線逾時", self.window.device_status.get())
        self.window.conversation_tree.delete(*self.window.conversation_tree.get_children())
        self.window.refresh_conversations()
        self.pump_until(lambda: bool(self.window.conversation_tree.get_children()))
        self.assertTrue(self.window.send_button.instate(("disabled",)))


class UiEntrypointTests(unittest.TestCase):
    def test_help_works_without_opening_a_window(self):
        result = subprocess.run([sys.executable, "-m", "client.ui", "--help"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0)
        self.assertIn("--demo", result.stdout)

    def test_demo_cannot_use_a_personal_data_directory(self):
        result = subprocess.run([sys.executable, "-m", "client.ui", "--demo", "--data-dir", "personal"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertIn("not allowed", result.stderr)


if __name__ == "__main__":
    unittest.main()
