import asyncio
import gc
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from client.application.device_keys import DeviceKeyStatus
from client.device.secure import SecureDeviceProvider
from client.ui.window import BrowserWindow
from client.ui.worker import AsyncWorker, Reply
from client.ui.device_keys_window import DeviceKeyReply
from tests.client.device_key_fixtures import SECRET, device_key_application
from tests.client.test_schema_v2 import DEVICE, SERVER


class DeviceKeysWindowTests(unittest.TestCase):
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
        self.temporary = tempfile.TemporaryDirectory(prefix="m226-key-ui-")
        self.app, self.access, self.rest = device_key_application(self.temporary.name)
        self.worker = AsyncWorker(lambda: self.app)
        self.window = BrowserWindow(self.root, self.worker, SERVER)
        self.root.deiconify()
        self.root.update()
        self.addCleanup(self.cleanup)
        self.window.username.set("alice")
        self.window.password.set("login-password")
        self.window.login_button.invoke()
        self.pump(lambda: self.window.session is not None)

    def cleanup(self):
        self.window.close()
        self.assertTrue(self.worker.join(10))
        self.temporary.cleanup()
        self.assertEqual(self.errors, [])
        self.app = self.window = self.root = None
        gc.collect()

    def pump(self, predicate):
        deadline = time.monotonic() + 12
        while time.monotonic() < deadline:
            self.root.update()
            if predicate():
                return
            time.sleep(.01)
        self.fail("Device-key UI did not finish: " + self.window.status.get())

    def dialog(self):
        self.window.device_keys_button.invoke()
        self.pump(lambda: self.window._device_keys_dialog is not None and not self.window._device_keys_dialog.busy)
        return self.window._device_keys_dialog

    def first_unlock(self, dialog):
        dialog.secret.set(SECRET.decode())
        dialog.unlock_button.invoke()
        self.assertEqual(dialog.secret.get(), "")
        self.pump(lambda: not dialog.busy)
        self.assertEqual(dialog.view.status, DeviceKeyStatus.MISSING)

    def create(self, dialog):
        self.first_unlock(dialog)
        dialog.secret.set(SECRET.decode())
        dialog.confirm.set(SECRET.decode())
        with patch("client.ui.device_keys_window.messagebox.askokcancel", return_value=True):
            dialog.create_button.invoke()
        self.assertEqual((dialog.secret.get(), dialog.confirm.get()), ("", ""))
        self.pump(lambda: not dialog.busy)
        self.assertEqual(dialog.view.status, DeviceKeyStatus.CREATED)

    def test_explicit_tk_creation_and_existing_initialize_controls(self):
        dialog = self.dialog()
        self.assertEqual(dialog.view.status, DeviceKeyStatus.LOCKED)
        self.assertTrue(dialog.create_button.instate(("disabled",)))
        self.create(dialog)
        self.assertEqual(self.rest.registrations, 0)
        self.assertFalse(dialog.initialize_button.instate(("disabled",)))
        dialog.initialize_button.invoke()
        self.pump(lambda: self.window.session.context.device_id == DEVICE)
        self.pump(lambda: self.window.own_devices.exists(DEVICE))
        self.assertEqual(self.rest.registrations, 1)
        self.assertEqual(self.window.own_devices.set(DEVICE, "裝置 ID"), DEVICE)
        self.assertEqual(self.window.own_devices.set(DEVICE, "本機"), "目前本機")
        self.assertIsNone(self.window._device_keys_dialog)

    def test_confirmation_cancel_has_no_creation_or_registration(self):
        dialog = self.dialog()
        self.first_unlock(dialog)
        dialog.secret.set(SECRET.decode())
        dialog.confirm.set(SECRET.decode())
        with patch("client.ui.device_keys_window.messagebox.askokcancel", return_value=False):
            dialog.create_button.invoke()
        self.assertEqual((dialog.secret.get(), dialog.confirm.get()), ("", ""))
        self.assertEqual(list(self.access.root.rglob("keys.v1")), [])
        self.assertEqual(self.rest.registrations, 0)

    def test_wrong_unlock_and_old_dialog_reply_do_not_enable_initialization(self):
        dialog = self.dialog()
        self.create(dialog)
        dialog.lock_button.invoke()
        self.pump(lambda: not dialog.busy)
        dialog.secret.set("incorrect-secret")
        dialog.unlock_button.invoke()
        self.pump(lambda: not dialog.busy)
        self.assertEqual(dialog.view.status, DeviceKeyStatus.UNLOCK_FAILED)
        self.assertTrue(dialog.initialize_button.instate(("disabled",)))
        before = dialog.result.get()
        dialog.reply(Reply("device_keys_operation", DeviceKeyReply("stale-dialog", object())))
        self.assertEqual(dialog.result.get(), before)
        self.assertEqual(self.rest.registrations, 0)

    def test_close_during_unlock_clears_input_and_grant_without_registration(self):
        dialog = self.dialog()
        self.create(dialog)
        entered, release = threading.Event(), threading.Event()
        original = SecureDeviceProvider.load_identity

        async def delayed(provider, scope):
            entered.set()
            await asyncio.to_thread(release.wait)
            return await original(provider, scope)

        with patch.object(SecureDeviceProvider, "load_identity", delayed):
            try:
                dialog.secret.set(SECRET.decode())
                dialog.unlock_button.invoke()
                self.pump(entered.is_set)
                dialog.close()
                self.assertEqual((dialog.secret.get(), dialog.confirm.get()), ("", ""))
            finally:
                release.set()
            self.pump(lambda: self.window._device_keys_dialog is None and not self.access.is_unlocked(self.window.session.context))
        self.assertEqual(self.rest.registrations, 0)

    def test_logout_clears_input_and_prior_login_unlock(self):
        dialog = self.dialog()
        self.create(dialog)
        origin = self.window.session.context
        dialog.secret.set("unsent-input")
        self.window.logout_button.invoke()
        self.pump(lambda: not self.access.is_unlocked(origin))
        self.assertEqual(dialog.secret.get(), "")
        self.assertIsNone(self.window._device_keys_dialog)

    def test_closing_completed_unlock_locks_without_registering(self):
        dialog = self.dialog()
        self.create(dialog)
        origin = self.window.session.context
        self.assertTrue(self.access.is_unlocked(origin))
        dialog.close()
        self.pump(lambda: not self.access.is_unlocked(origin))
        self.assertEqual(self.rest.registrations, 0)

    def test_dialog_fits_minimum_size_and_independent_input_confirmation(self):
        self.window.root.geometry("920x680")
        dialog = self.dialog()
        dialog.window.geometry("590x410")
        self.root.update()
        self.assertLessEqual(dialog.refresh_button.winfo_rooty() + dialog.refresh_button.winfo_height(),
                             dialog.window.winfo_rooty() + dialog.window.winfo_height())
        self.first_unlock(dialog)
        dialog.secret.set(SECRET.decode())
        dialog.confirm.set("different")
        dialog.create_button.invoke()
        self.assertIn("兩次輸入須相同", dialog.result.get())
        self.assertEqual(self.rest.registrations, 0)
