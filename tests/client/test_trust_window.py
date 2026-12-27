import gc
import tempfile
import time
import unittest
from unittest.mock import patch

from client.application.formal import formal_application
from client.application.trust import TrustStatus
from client.config import ClientSettings
from client.ui.window import BrowserWindow
from client.ui.worker import AsyncWorker, Reply
from client.ui.trust_window import TrustReply
from tests.client.device_key_fixtures import SECRET
from tests.client.test_schema_v2 import DEVICE, SERVER
from tests.client.trust_fixtures import TrustRest, peer


class TrustWindowTests(unittest.TestCase):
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
        self.temporary = tempfile.TemporaryDirectory(prefix="m228-tk-")
        self.rest = TrustRest()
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
        self.window.peer_username.set("bob")
        self.window.find_peer()
        self.pump(lambda: self.window.peer_devices.exists(self.rest.peer.device_id))
        self.window.peer_devices.selection_set(self.rest.peer.device_id)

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
        self.fail("Trust UI did not complete: " + self.window.status.get())

    def dialog(self):
        self.window.open_peer_trust()
        dialog = self.window._trust_dialog
        self.pump(lambda: not dialog.busy)
        self.assertEqual(dialog.view.status, TrustStatus.FIRST_USE)
        with patch("client.ui.trust_window.messagebox.askokcancel", return_value=True):
            dialog.initialize_button.invoke()
        self.pump(lambda: not dialog.busy and dialog.inspection is not None)
        return dialog

    def input_evidence(self, dialog):
        dialog.expected_x.set(self.rest.evidence.x25519)
        dialog.expected_e.set(self.rest.evidence.ed25519)
        dialog.confirmed.set(True)
        dialog.controls()

    def test_independent_fields_start_empty_and_explicit_approval_updates_real_state(self):
        dialog = self.dialog()
        self.assertEqual((dialog.expected_x.get(), dialog.expected_e.get(), dialog.confirmed.get()), ("", "", False))
        self.assertTrue(dialog.approve_button.instate(("disabled",)))
        self.assertIn(self.rest.evidence.x25519, dialog.peer.get())
        self.assertIn(SERVER, dialog.binding.get())
        self.assertIn(self.rest.peer.device_id, dialog.peer.get())
        self.assertTrue(self.window.handshake_button.instate(("disabled",)))
        self.input_evidence(dialog)
        dialog.approve_button.invoke()
        self.assertEqual((dialog.expected_x.get(), dialog.expected_e.get(), dialog.confirmed.get()), ("", "", False))
        self.pump(lambda: not dialog.busy and dialog.inspection is not None and dialog.inspection.row.state == "trusted")
        self.pump(lambda: self.window.peer_devices.set(self.rest.peer.device_id, "公鑰信任") == "已手動信任")
        self.assertEqual(self.window.peer_devices.set(self.rest.peer.device_id, "狀態"), "有效")
        self.assertTrue(dialog.approve_button.instate(("disabled",)))
        dialog.close()
        self.window.open_peer_trust()
        reopened = self.window._trust_dialog
        self.pump(lambda: not reopened.busy and reopened.inspection is not None)
        self.assertEqual(reopened.inspection.row.state, "trusted")
        self.assertEqual((reopened.expected_x.get(), reopened.expected_e.get()), ("", ""))

    def test_own_fingerprint_view_guides_to_peer_view_where_evidence_is_editable(self):
        self.window.open_own_trust()
        own = self.window._trust_dialog
        self.pump(lambda: not own.busy)
        self.assertIsNone(own.target)
        self.assertIn("對方裝置", own.guidance)
        self.assertFalse(own.approve_button.winfo_ismapped())
        self.assertTrue(all(not entry.winfo_ismapped() for entry in own.entries))
        with patch("client.ui.trust_window.messagebox.askokcancel", return_value=True):
            own.initialize_button.invoke()
        self.pump(lambda: not own.busy and own.view.status is TrustStatus.READY)
        self.assertLessEqual(own.local_revoke_button.winfo_rooty() + own.local_revoke_button.winfo_height(),
                             own.window.winfo_rooty() + own.window.winfo_height())
        own.close()
        self.window.open_peer_trust()
        peer_view = self.window._trust_dialog
        self.pump(lambda: not peer_view.busy and peer_view.inspection is not None)
        for entry, value in zip(peer_view.entries, (self.rest.evidence.x25519, self.rest.evidence.ed25519)):
            self.assertTrue(entry.winfo_ismapped())
            self.assertFalse(entry.instate(("disabled",)))
            entry.insert(0, value)
        peer_view.check.invoke()
        self.assertFalse(peer_view.approve_button.instate(("disabled",)))
        peer_view.approve_button.invoke()
        self.pump(lambda: not peer_view.busy and peer_view.inspection is not None
                  and peer_view.inspection.row.state == "trusted")

    def test_server_key_change_rejects_open_dialog_approval(self):
        dialog = self.dialog()
        self.input_evidence(dialog)
        self.rest.peer, _ = peer(device_id=self.rest.peer.device_id)
        dialog.approve_button.invoke()
        self.pump(lambda: not dialog.busy)
        self.assertIsNone(dialog.inspection)
        self.assertIn("重新查詢", dialog.result.get())
        self.assertEqual((dialog.expected_x.get(), dialog.expected_e.get()), ("", ""))
        self.assertTrue(dialog.approve_button.instate(("disabled",)))

    def test_cancel_and_old_dialog_reply_cannot_repopulate_evidence(self):
        dialog = self.dialog()
        self.input_evidence(dialog)
        ticket = dialog.inspection.ticket
        dialog.close()
        self.assertEqual((dialog.expected_x.get(), dialog.expected_e.get()), ("", ""))
        self.window.open_peer_trust()
        reopened = self.window._trust_dialog
        self.pump(lambda: not reopened.busy and reopened.inspection is not None)
        before = reopened.peer.get()
        reopened.reply(Reply("trust_operation", TrustReply(dialog.dialog_id, object())))
        self.assertEqual(reopened.peer.get(), before)
        self.assertEqual(reopened.expected_x.get(), "")
        self.assertNotEqual(reopened.inspection.ticket, ticket)

    def test_logout_closes_dialog_and_clears_typed_evidence(self):
        dialog = self.dialog()
        self.input_evidence(dialog)
        self.window.logout_button.invoke()
        self.assertTrue(dialog.closed)
        self.assertIsNone(self.window._trust_dialog)
        self.assertEqual((dialog.expected_x.get(), dialog.expected_e.get()), ("", ""))
        self.pump(lambda: self.app._auth.current_session is None)

    def test_initialization_confirmation_cancel_creates_no_store(self):
        from pathlib import Path
        self.window.open_own_trust()
        dialog = self.window._trust_dialog
        self.pump(lambda: not dialog.busy)
        self.assertEqual(dialog.view.status, TrustStatus.FIRST_USE)
        with patch("client.ui.trust_window.messagebox.askokcancel", return_value=False):
            dialog.initialize_button.invoke()
        self.assertEqual(list(Path(self.temporary.name).rglob("trust.v1")), [])
        self.assertTrue(dialog.approve_button.instate(("disabled",)))

    def test_missing_existing_store_disables_initialization_and_approval(self):
        from pathlib import Path
        dialog = self.dialog()
        dialog.close()
        trust_file, = Path(self.temporary.name).rglob("trust.v1")
        trust_file.unlink()
        self.window.open_peer_trust()
        missing = self.window._trust_dialog
        self.pump(lambda: not missing.busy)
        self.assertEqual(missing.view.status, TrustStatus.UNAVAILABLE)
        self.assertTrue(missing.initialize_button.instate(("disabled",)))
        self.assertTrue(missing.approve_button.instate(("disabled",)))
        self.assertFalse(trust_file.exists())
