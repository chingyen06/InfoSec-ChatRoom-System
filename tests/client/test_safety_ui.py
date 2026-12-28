import gc
import tempfile
import time
import unittest
from dataclasses import replace
from unittest.mock import patch
from uuid import uuid4

from client.application.formal import formal_application
from client.application.safety import SafetyState
from client.config import ClientSettings
from client.ui.chat_state import UiChatReply
from client.ui.window import BrowserWindow
from client.ui.worker import AsyncWorker, Notice, Reply
from tests.client.device_key_fixtures import SECRET
from tests.client.test_device_transport import AuthSocket
from tests.client.test_revocations import RevocationRest
from tests.client.test_schema_v2 import DEVICE, SERVER


class SafetyUiTests(unittest.TestCase):
    def setUp(self):
        import tkinter as tk
        try:
            self.root = tk.Tk()
        except tk.TclError:
            self.skipTest("Tk display unavailable")
        self.root.withdraw()
        self.root.attributes("-alpha", 0.0)
        self.errors = []
        self.root.report_callback_exception = lambda *args: self.errors.append(args)
        self.temporary = tempfile.TemporaryDirectory(prefix="m235-ui-")
        self.rest = RevocationRest()
        settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.temporary.name)
        self.app = formal_application(settings, server_id="configured-server", client_factory=lambda _: self.rest)
        self.worker = AsyncWorker(lambda: self.app)
        self.window = BrowserWindow(self.root, self.worker, SERVER)
        self.root.deiconify()
        self.addCleanup(self.cleanup)
        self.window.username.set("alice")
        self.window.password.set("login-password")
        self.window.login_button.invoke()
        self.pump(lambda: self.window.session is not None and self.window._safety is not None)

    def cleanup(self):
        self.window.close()
        self.assertTrue(self.worker.join(15))
        self.temporary.cleanup()
        self.assertEqual(self.errors, [])
        self.app = self.worker = self.window = self.root = None
        gc.collect()

    def pump(self, condition):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            self.root.update()
            if condition():
                return
            time.sleep(.01)
        self.fail(self.window.status.get() + " / " + self.window.connection_status.get())

    def operation(self, operation):
        results = []
        async def run(app):
            try:
                results.append((True, await operation(app)))
            except Exception as error:
                results.append((False, error))
        self.worker.submit("fixture", run)
        self.pump(lambda: bool(results))
        if not results[0][0]:
            raise results[0][1]
        return results[0][1]

    def ready(self):
        async def initialize(app):
            await app.create_device_keys("Alice", SECRET)
            return await app.initialize_device()
        self.worker.submit("device_init", initialize)
        self.pump(lambda: self.window.session.context.device_id == DEVICE and
                  self.window._safety is not None and self.window._safety.can_connect)

    def test_locked_uninitialized_and_backup_controls_follow_real_application(self):
        w = self.window
        self.assertTrue(w.connect_button.instate(("disabled",)))
        self.assertTrue(w.initialize_button.instate(("disabled",)))
        self.assertFalse(w.device_keys_button.instate(("disabled",)))
        self.operation(lambda app: app.create_device_keys("Alice", SECRET))
        self.pump(lambda: w._safety.state is SafetyState.NOT_INITIALIZED)
        self.assertFalse(w.initialize_button.instate(("disabled",)))
        self.assertTrue(w.connect_button.instate(("disabled",)))
        w.initialize_button.invoke()
        self.pump(lambda: w._safety is not None and w._safety.can_connect)
        self.assertFalse(w.connect_button.instate(("disabled",)))
        self.assertTrue(w.backup_button.instate(("disabled",)))

    def test_archive_consent_read_only_and_lock_clear_visible_content(self):
        w = self.window
        self.assertTrue(w.archive.button.instate(("disabled",)))
        self.ready()
        with patch("client.ui.archive_window.messagebox.askokcancel", return_value=False), \
                patch("client.ui.archive_window.simpledialog.askstring") as prompt:
            w.archive.change("create")
            prompt.assert_not_called()
        self.assertEqual(w.archive.state, "locked")
        password = uuid4().hex
        with patch("client.ui.archive_window.messagebox.askokcancel", return_value=True), \
                patch("client.ui.archive_window.simpledialog.askstring", return_value=password):
            w.archive.change("create")
            self.pump(lambda: w.archive.pending is None and w.archive.state == "enabled")
            w.archive.change("read")
            self.pump(lambda: w.archive.pending is None and w.archive.state == "read_only")
        self.assertNotIn(password, w.status.get())
        w.archive.expires = time.time() + 30
        w.details.set("sample content")
        w.archive.change("lock")
        self.assertNotIn("sample content", w.details.get())
        self.pump(lambda: w.archive.pending is None and w.archive.state == "locked")

    def test_backup_key_requires_confirmation_and_enables_ciphertext_backup(self):
        w = self.window
        self.assertTrue(w.backup_key_button.instate(("disabled",)))
        self.ready()
        with patch("client.ui.window.messagebox.askokcancel", return_value=False):
            w.backup_key_button.invoke()
        self.assertIsNone(w._key_change)
        self.assertTrue(w.backup_button.instate(("disabled",)))
        with patch("client.ui.window.messagebox.askokcancel", return_value=True):
            w.backup_key_button.invoke()
        self.pump(lambda: not w.backup_button.instate(("disabled",)))
        self.assertEqual(w.backup_key_button.cget("text"), "輪替備份金鑰")
        w.backup_button.invoke()
        self.pump(lambda: w._recovery_dialog is not None and w._recovery_dialog.ready)
        dialog = w._recovery_dialog
        dialog.backup_button.invoke()
        self.pump(lambda: not dialog.busy)
        self.assertIn("加密備份已建立", dialog.result.get())
        self.assertNotIn(SECRET.decode(), dialog.result.get())

    def test_authentication_failure_requires_explicit_recheck_and_stop_closes_original_runtime(self):
        self.ready()
        w, sockets = self.window, []
        async def connector(*args, **kwargs):
            socket = AuthSocket(self.app._auth.current_session.context)
            if not sockets:
                socket.incoming.get_nowait()
                socket.incoming.put_nowait("invalid authentication")
            else:
                socket.accept()
            sockets.append(socket)
            return socket
        with patch("client.device.integration.connect_websocket", connector):
            w.connect_button.invoke()
            self.pump(lambda: w._safety is not None and w._safety.state is SafetyState.AUTH_FAILED)
            self.assertFalse(w._chat_connected)
            self.assertTrue(w.connect_button.instate(("disabled",)))
            self.assertTrue(sockets[0].closed.is_set())
            w.connect_button.invoke()
            self.assertEqual(len(sockets), 1)
            w.safety_refresh_button.invoke()
            self.pump(lambda: w._safety is not None and w._safety.can_connect)
            w.connect_button.invoke()
            self.pump(lambda: w._chat_connected and w.chat.runtime_id is not None)
            w.stop_button.invoke()
            self.pump(lambda: sockets[-1].closed.is_set() and w.chat.runtime_id is None)
            self.assertFalse(w._chat_connected)

    def test_peer_selection_erases_drafts_plaintext_and_rejects_late_notices(self):
        self.ready()
        w = self.window
        w.peer_username.set("bob")
        w.find_peer()
        self.pump(lambda: w.peer_devices.exists(self.rest.second.device_id))
        w.peer_devices.selection_set(self.rest.peer.device_id)
        self.root.update()
        w.message_input.insert("1.0", "old draft")
        w.chat.remember("old-message", "old plaintext")
        epoch, selection_epoch, context = w._chat_epoch, w._chat_selection_epoch, w.session.context
        w.peer_devices.selection_set(self.rest.second.device_id)
        self.pump(lambda: w._chat_selection_epoch != selection_epoch)
        self.assertEqual(w._chat_epoch, epoch)
        self.assertEqual(w.message_input.get("1.0", "end-1c"), "")
        self.assertEqual(w.chat.text, {})
        self.assertNotIn("old plaintext", w.details.get())
        before = w.status.get()
        w._reply(Reply("chat_send", UiChatReply(epoch, None, Notice("old failure", True), context,
            selection_epoch=selection_epoch)))
        self.assertIsNotNone(w.session)
        self.assertEqual(w.status.get(), before)
        w._reply(Reply("chat_send", UiChatReply(w._chat_epoch, None, Notice("old runtime", True),
            context, "previous-runtime")))
        self.assertIsNotNone(w.session)
        self.assertEqual(w.status.get(), before)
        wrong_login = replace(context, login_id=str(uuid4()))
        w._reply(Reply("chat_send", UiChatReply(w._chat_epoch, None, Notice("old login", True), wrong_login)))
        self.assertIsNotNone(w.session)
        self.assertEqual(w.status.get(), before)

    def test_unsigned_device_status_stops_connect_without_claiming_permanent_revocation(self):
        self.ready()
        w = self.window
        self.rest.devices[0]["status"] = "revoked"
        w.initialize_button.invoke()
        self.pump(lambda: w._safety is not None and w._safety.state is SafetyState.DEVICE_UNAVAILABLE)
        self.assertIn("尚未確認本機永久撤銷", w.device_status.get())
        self.assertTrue(w.connect_button.instate(("disabled",)))
        self.assertFalse(w.initialize_button.instate(("disabled",)))
        self.rest.devices[0]["status"] = "active"
        w.initialize_button.invoke()
        self.pump(lambda: w._safety is not None and w._safety.can_connect)
        self.assertEqual(self.rest.registrations, 1)
