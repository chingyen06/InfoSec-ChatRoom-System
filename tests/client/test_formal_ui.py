import gc
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from client.application.formal import formal_application
from client.config import ClientSettings
from client.ui.window import BrowserWindow
from client.ui.worker import AsyncWorker
from tests.client.device_key_fixtures import DeviceRest, SECRET
from tests.client.test_schema_v2 import DEVICE, SERVER


class FormalUiTests(unittest.TestCase):
    def test_formal_factory_drives_real_tk_keys_initialization_and_terminal_close(self):
        import tkinter as tk
        try:
            root = tk.Tk()
        except tk.TclError:
            self.skipTest("Tk display unavailable")
        root.withdraw()
        root.attributes("-alpha", 0.0)
        errors = []
        root.report_callback_exception = lambda *error: errors.append(error)
        with tempfile.TemporaryDirectory(prefix="m223-ui-") as directory:
            settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=directory)
            rest = DeviceRest()
            app = formal_application(settings, server_id="configured", client_factory=lambda _: rest)
            worker = AsyncWorker(lambda: app)
            window = BrowserWindow(root, worker, SERVER)
            root.deiconify()

            def pump(condition):
                limit = time.monotonic() + 12
                while time.monotonic() < limit:
                    root.update()
                    if condition():
                        return
                    time.sleep(.01)
                self.fail("Formal UI did not finish")

            try:
                window.username.set("alice")
                window.password.set("login-password")
                window.login_button.invoke()
                pump(lambda: window.session is not None)
                window.device_keys_button.invoke()
                pump(lambda: window._device_keys_dialog is not None and not window._device_keys_dialog.busy)
                dialog = window._device_keys_dialog
                self.assertNotEqual(dialog.view.status, "not_configured")
                dialog.secret.set(SECRET.decode())
                dialog.unlock_button.invoke()
                pump(lambda: not dialog.busy)
                dialog.secret.set(SECRET.decode())
                dialog.confirm.set(SECRET.decode())
                with patch("client.ui.device_keys_window.messagebox.askokcancel", return_value=True):
                    dialog.create_button.invoke()
                pump(lambda: not dialog.busy)
                dialog.initialize_button.invoke()
                pump(lambda: window.session.context.device_id == DEVICE)
                self.assertEqual(rest.registrations, 1)
            finally:
                window.close()
                self.assertTrue(worker.join(10))
                self.assertTrue(app._closed)
                self.assertIsNone(app._auth.current_session)
                self.assertFalse(app._device_integrations._pending)
        self.assertEqual(errors, [])
        dialog = window = root = app = None
        gc.collect()

    def test_ui_entrypoint_uses_formal_factory_and_closes_worker(self):
        from client.ui.__main__ import main
        import tkinter as tk
        try:
            probe = tk.Tk()
            probe.destroy()
        except tk.TclError:
            self.skipTest("Tk display unavailable")
        apps = []
        rest = DeviceRest()

        def factory(settings, *, server_id):
            app = formal_application(settings, server_id=server_id, client_factory=lambda _: rest)
            apps.append(app)
            return app

        def window(root, worker, server_url, **kwargs):
            actual = BrowserWindow(root, worker, server_url, **kwargs)
            root.after(0, actual.close)
            return actual

        with tempfile.TemporaryDirectory(prefix="m223-entry-") as directory:
            with patch("client.ui.__main__.formal_application", factory), patch("client.ui.window.BrowserWindow", window):
                self.assertEqual(main(["--data-dir", directory, "--server-id", "explicit"]), 0)
        self.assertEqual(len(apps), 1)
        self.assertIsNotNone(apps[0]._device_integrations)
        self.assertTrue(apps[0]._closed)
        gc.collect()


class TerminalWorkerTests(unittest.TestCase):
    def test_worker_prefers_terminal_close_over_logout(self):
        closed = threading.Event()

        class Application:
            async def close(self):
                closed.set()

            async def logout(self):
                raise AssertionError("Terminal close was bypassed")

        worker = AsyncWorker(Application)
        worker.close()
        self.assertTrue(worker.join(5))
        self.assertTrue(closed.is_set())

    def test_failed_terminal_close_is_reported_without_raw_exception(self):
        class Application:
            async def close(self):
                raise RuntimeError("private-cleanup-detail")

        worker = AsyncWorker(Application)
        worker.close()
        self.assertFalse(worker.join(5))
