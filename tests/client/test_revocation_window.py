import gc
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
from types import SimpleNamespace

from client.application.formal import formal_application
from client.config import ClientSettings
from client.ui.revocation_window import RevocationReply
from client.ui.window import BrowserWindow
from client.ui.worker import AsyncWorker, Reply
from client.transport.http_client import HttpTransportError
from client.device.secure import SecureDeviceProvider
from client.device.identity import DeviceError
from tests.client.device_key_fixtures import SECRET
from tests.client.test_revocations import RevocationRest
from tests.client.test_schema_v2 import DEVICE, SERVER


class RevocationWindowTests(unittest.TestCase):
    def test_peer_fence_preserves_other_peer_text_runtime_and_worker_tasks(self):
        peer = self.rest.peer.user_id, self.rest.peer.device_id
        other = self.rest.second.user_id, self.rest.second.device_id
        chat = self.window.chat
        chat.runtime_id = "existing-runtime"
        chat.sessions = {"revoked-session": SimpleNamespace(peer_user_id=peer[0], peer_device_id=peer[1]),
                         "other-session": SimpleNamespace(peer_user_id=other[0], peer_device_id=other[1])}
        chat.remember("revoked-message", "remove", peer=peer)
        chat.remember("other-message", "keep", peer=other)
        self.window._chat_busy.add("send")
        self.window._pending_sends["other-send"] = (*other, "other-session")
        epoch = self.window._chat_epoch
        with patch.object(self.worker, "cancel_channels", wraps=self.worker.cancel_channels) as cancel:
            self.window._prevent_peer_chat(*peer)
        cancel.assert_not_called()
        self.assertEqual(self.window._chat_epoch, epoch)
        self.assertEqual(chat.runtime_id, "existing-runtime")
        self.assertEqual(chat.text, {"other-message": "keep"})
        self.assertEqual(set(chat.sessions), {"other-session"})
        self.assertIn("other-send", self.window._pending_sends)
        self.assertIn("send", self.window._chat_busy)
        chat.remember("late-message", "discard", peer=peer)
        self.assertNotIn("late-message", chat.text)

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
        self.temporary = tempfile.TemporaryDirectory(prefix="m234-tk-")
        self.rest = RevocationRest()
        config = ClientSettings.from_env({}, rest_url=SERVER, data_dir=self.temporary.name)
        self.app = formal_application(config, server_id="configured", client_factory=lambda _: self.rest)
        self.worker = AsyncWorker(lambda: self.app)
        self.window = BrowserWindow(self.root, self.worker, SERVER)
        self.root.deiconify()
        self.window.username.set("alice")
        self.window.password.set("login-password")
        self.window.login_button.invoke()
        self.pump(lambda: self.window.session is not None)
        async def prepare(app):
            await app.create_device_keys("Alice", SECRET)
            return await app.initialize_device()
        self.worker.submit("device_init", prepare)
        self.pump(lambda: self.window.session.context.device_id == DEVICE)

    def tearDown(self):
        if hasattr(self, "window"):
            self.window.close()
            self.assertTrue(self.worker.join(15))
            self.temporary.cleanup()
            self.assertEqual(self.errors, [])
            self.window = self.root = self.worker = self.app = None
            gc.collect()

    def pump(self, condition):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            self.root.update()
            if condition():
                return
            time.sleep(.01)
        self.fail("Revocation UI did not complete: " + self.window.status.get())

    def local_dialog(self):
        self.window.open_local_revocation()
        dialog = self.window._revocation_dialog
        self.pump(lambda: not dialog.busy)
        return dialog

    def confirm(self, dialog, *, accepted=True):
        dialog.confirmed.set(True)
        dialog.controls()
        with patch("client.ui.revocation_window.messagebox.askokcancel", return_value=accepted) as confirmation:
            dialog.revoke_button.invoke()
        if accepted:
            self.pump(lambda: not dialog.busy)
        return confirmation

    def test_confirmation_cancel_does_not_create_any_stop_or_sdk_mutation(self):
        dialog = self.local_dialog()
        self.assertFalse(dialog.server.get())
        self.assertTrue(dialog.revoke_button.instate(("disabled",)))
        dialog.secret.set("unsent-dedicated-input")
        self.confirm(dialog, accepted=False)
        self.assertEqual(dialog.secret.get(), "")
        self.assertFalse(dialog.view.accepted)
        self.assertEqual(self.rest.deletes, [])
        self.assertEqual(list(Path(self.temporary.name).rglob("member2-security-stops")), [])

    def test_local_sdk_success_and_server_not_requested_are_separate(self):
        dialog = self.local_dialog()
        self.assertIn(DEVICE, dialog.binding.get())
        self.assertIn(SERVER, dialog.binding.get())
        confirmation = self.confirm(dialog)
        self.assertIn(DEVICE, confirmation.call_args.args[1])
        self.assertTrue(dialog.view.accepted and dialog.view.keys and dialog.view.metadata)
        self.assertEqual(dialog.view.server, "not_requested")
        self.assertIn("金鑰端：已永久撤銷", dialog.result.get())
        self.assertIn("伺服器端：未請求", dialog.result.get())
        self.assertIsNone(self.window.session.context.device_id)
        self.assertEqual(self.rest.deletes, [])
        self.root.update()
        self.assertLessEqual(dialog.revoke_button.winfo_rooty() + dialog.revoke_button.winfo_height(),
                             dialog.window.winfo_rooty() + dialog.window.winfo_height())

    def test_server_timeout_remains_visibly_unknown_after_local_success(self):
        self.rest.delete_error = HttpTransportError("timeout")
        dialog = self.local_dialog()
        dialog.server.set(True)
        self.confirm(dialog)
        self.assertTrue(dialog.view.keys)
        self.assertEqual(dialog.view.server, "unknown")
        self.assertIn("結果不明", dialog.result.get())
        self.assertNotIn("伺服器回報已撤銷", dialog.result.get())

    def test_peer_can_be_revoked_offline_without_active_runtime(self):
        ready = threading.Event()
        context = self.window.session.context
        async def approve(app):
            await app.initialize_trust(origin=context)
            inspection = (await app.inspect_device_trust("bob", self.rest.peer.device_id, origin=context)).value
            await app.approve_device_trust(inspection.ticket, self.rest.evidence, confirmed=True, origin=context)
            ready.set()
        self.worker.submit("test_prepare_peer", approve)
        self.pump(ready.is_set)
        self.rest.handler = lambda *args: (_ for _ in ()).throw(HttpTransportError("network"))
        self.window.open_peer_revocation((self.rest.peer.user_id, self.rest.peer.device_id))
        dialog = self.window._revocation_dialog
        self.pump(lambda: not dialog.busy)
        self.assertEqual(dialog.view.kind, "peer")
        self.assertIn(self.rest.peer.user_id, dialog.binding.get())
        self.assertTrue(dialog.server_check.instate(("disabled",)))
        self.confirm(dialog)
        self.assertTrue(dialog.view.accepted and dialog.view.trust)
        self.assertIn("信任儲存：已永久撤銷", dialog.result.get())
        self.assertEqual(self.rest.deletes, [])

    def test_old_dialog_reply_and_logout_never_repopulate_secret_or_confirmation(self):
        old = self.local_dialog()
        old.close()
        current = self.local_dialog()
        before = current.binding.get()
        current.reply(Reply("revocation_operation", RevocationReply(old.dialog_id, object())))
        self.assertEqual(current.binding.get(), before)
        current.secret.set("not-submitted")
        current.confirmed.set(True)
        self.window.logout_button.invoke()
        self.assertTrue(current.closed)
        self.assertEqual(current.secret.get(), "")
        self.assertFalse(current.confirmed.get())
        self.assertIsNone(self.window._revocation_dialog)

    def test_pending_sdk_revocation_uses_one_dedicated_secret_for_explicit_retry(self):
        dialog = self.local_dialog()
        with patch.object(SecureDeviceProvider, "revoke", side_effect=DeviceError("fixture")):
            self.confirm(dialog)
        self.assertTrue(dialog.view.accepted)
        self.assertFalse(dialog.view.keys)
        self.assertTrue(dialog.view.requires_secret)
        self.assertFalse(dialog.secret_entry.instate(("disabled",)))
        dialog.secret.set(SECRET.decode())
        self.confirm(dialog)
        self.assertTrue(dialog.view.keys)
        self.assertEqual(dialog.secret.get(), "")
        self.assertEqual(self.rest.deletes, [])
