"""Real Tk backup/preview/confirmation controls with real P4 encrypted files."""

import asyncio
import gc
import tempfile
import threading
import time
import unittest
from contextlib import closing
from unittest.mock import patch

from client.application.auth import AuthenticatedResult
from client.application.backups import BackupOutcome, BackupStatus
from client.domain.messages import MessageEnvelope
from client.recovery.backup import BackupManager
from client.storage.messages import MessageRepository
from client.ui.recovery_window import RecoveryUiReply
from client.ui.window import BrowserWindow
from client.ui.worker import AsyncWorker, Reply
from tests.client.backup_fixtures import backup_application
from tests.client.test_messages import message_out
from tests.client.test_schema_v2 import DEVICE, SERVER, SESSION


class RecoveryWindowTests(unittest.TestCase):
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
        self.temporary = tempfile.TemporaryDirectory(prefix="m2-recovery-ui-")
        directory = self.temporary.name
        self.worker = AsyncWorker(lambda: backup_application(directory))
        self.window = BrowserWindow(self.root, self.worker, SERVER)
        self.root.deiconify()
        self.root.update()
        self.addCleanup(self.cleanup)
        self.window.username.set("alice")
        self.window.password.set("fixture-password")
        self.window.login_button.invoke()
        self.pump(lambda: self.window.session is not None)
        self.window.initialize_button.invoke()
        self.pump(lambda: self.window.session.context.device_id == DEVICE)

    def cleanup(self):
        self.window.close()
        self.assertTrue(self.worker.join(5))
        self.temporary.cleanup()
        self.assertEqual(self.errors, [])
        self.window = self.root = None
        gc.collect()

    def pump(self, predicate):
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline:
            self.root.update()
            if predicate():
                return
            time.sleep(.005)
        self.fail(self.window.status.get())

    def operation(self, operation):
        result = []
        async def invoke(app):
            try:
                result.append((True, await operation(app)))
            except Exception as error:
                result.append((False, error))
        self.worker.submit("fixture", invoke)
        self.pump(lambda: bool(result))
        if not result[0][0]:
            raise result[0][1]
        return result[0][1]

    def open_dialog(self):
        self.window.backup_button.invoke()
        self.pump(lambda: self.window._recovery_dialog is not None and not self.window._recovery_dialog.busy)
        return self.window._recovery_dialog

    def backup(self, dialog):
        dialog.filename.set("ui-history.enc")
        dialog.backup_button.invoke()
        self.pump(lambda: not dialog.busy)
        self.assertIn("加密備份已建立", dialog.result.get())

    def remove_fixture_message(self):
        async def remove(app):
            with closing(app._database.connect()) as db:
                with db:
                    db.execute("DELETE FROM envelopes WHERE message_id=?", (message_out()["id"],))
        self.operation(remove)

    def test_backup_preview_confirm_restore_through_real_tk_controls(self):
        dialog = self.open_dialog()
        self.assertTrue(dialog.ready)
        self.assertTrue(dialog.restore_button.instate(("disabled",)))
        self.backup(dialog)
        self.assertIn("ui-history.enc", dialog.entry.cget("values"))
        self.remove_fixture_message()
        dialog.preview_button.invoke()
        self.pump(lambda: not dialog.busy)
        self.assertIn("可新增 1 筆", dialog.result.get())
        self.assertIn("密文信封", dialog.result.get())
        self.assertIn("不代表可讀訊息數", dialog.result.get())
        self.assertIn("可讀／過期筆數未確認", dialog.result.get())
        self.assertIsNotNone(dialog.preview_id)
        self.assertFalse(dialog.restore_button.instate(("disabled",)))
        dialog.restore_button.invoke()
        self.pump(lambda: not dialog.busy)
        self.assertIn("同裝置恢復完成", dialog.result.get())
        self.assertIn("新增 1 筆密文信封", dialog.result.get())
        self.assertIn("過期副本無法還原明文", dialog.result.get())
        self.assertTrue(dialog.restore_button.instate(("disabled",)))
        async def stored(app):
            with closing(app._database.connect()) as db:
                return (tuple(db.execute("SELECT verification_state,decryption_state,is_read FROM message_states").fetchone()),
                        db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0])
        self.assertEqual(self.operation(stored), (("pending", "pending", 0), 0))

    def test_unconfigured_provider_is_visible_and_cannot_enable_actions(self):
        async def unconfigured(app):
            app._backups._security = None
        self.operation(unconfigured)
        dialog = self.open_dialog()
        self.assertIn("金鑰提供者尚未設定", dialog.result.get())
        self.assertFalse(dialog.ready)
        for button in (dialog.backup_button, dialog.preview_button, dialog.restore_button):
            self.assertTrue(button.instate(("disabled",)))
        self.assertFalse(dialog.refresh_button.instate(("disabled",)))

    def test_conflict_table_reports_id_and_field_without_envelope_payload(self):
        dialog = self.open_dialog()
        self.backup(dialog)
        async def conflicting(app):
            envelope = MessageEnvelope.from_message_out(message_out(session_id=SESSION, signature="private-signature-value"))
            with closing(app._database.connect()) as db:
                with db:
                    db.execute("UPDATE envelopes SET raw_json=?,signature=? WHERE message_id=?",
                               (envelope.raw_json, "private-signature-value", envelope.id))
        self.operation(conflicting)
        dialog.preview_button.invoke()
        self.pump(lambda: not dialog.busy)
        self.assertIn("衝突", dialog.result.get())
        rows = dialog.conflicts.get_children()
        self.assertEqual(len(rows), 1)
        values = dialog.conflicts.item(rows[0], "values")
        self.assertEqual(values, (message_out()["id"], "簽章"))
        self.assertNotIn("private-signature", str(values) + dialog.result.get())
        self.assertTrue(dialog.restore_button.instate(("disabled",)))

    def test_filename_edit_invalidates_preview_and_late_reply_does_not_reenable_restore(self):
        dialog = self.open_dialog()
        self.backup(dialog)
        dialog.preview_button.invoke()
        self.pump(lambda: not dialog.busy)
        old = Reply("recovery_operation", RecoveryUiReply(dialog.dialog_id, "preview", "ui-history.enc",
              AuthenticatedResult(self.window.session.context, BackupOutcome(BackupStatus.PREVIEW_READY, preview_id=dialog.preview_id))))
        dialog.filename.set("different.enc")
        self.window._reply(old)
        self.assertIsNone(dialog.preview_id)
        self.assertTrue(dialog.restore_button.instate(("disabled",)))

    def test_logout_and_reinitialization_close_dialog_and_discard_old_replies(self):
        dialog = self.open_dialog()
        old = Reply("recovery_operation", RecoveryUiReply(dialog.dialog_id, "view", None,
              AuthenticatedResult(self.window.session.context, BackupOutcome(BackupStatus.READY))))
        self.window.initialize_button.invoke()
        self.assertTrue(dialog.closed)
        self.assertIsNone(self.window._recovery_dialog)
        self.pump(lambda: self.window.session.context.device_id == DEVICE)
        replacement = self.open_dialog()
        self.assertNotEqual(replacement.dialog_id, dialog.dialog_id)
        self.window._reply(old)
        self.assertIsNone(replacement.preview_id)
        self.window.logout_button.invoke()
        self.assertTrue(replacement.closed)
        self.assertEqual(replacement.result.get(), "")
        self.assertIsNone(self.window._recovery_dialog)
        self.window._reply(old)
        self.assertIsNone(self.window._recovery_dialog)

    def test_slow_backup_keeps_tk_responsive_and_close_cancels_before_publication(self):
        dialog = self.open_dialog()
        entered, release = threading.Event(), threading.Event()
        original = BackupManager.create_backup
        def delayed(manager, *args, **kwargs):
            entered.set()
            if not release.wait(4):
                raise AssertionError("fixture worker not released")
            return original(manager, *args, **kwargs)
        with patch.object(BackupManager, "create_backup", delayed):
            dialog.filename.set("cancelled.enc")
            dialog.backup_button.invoke()
            try:
                self.pump(entered.is_set)
                ticks = []
                self.root.after(10, lambda: ticks.append(True))
                self.pump(lambda: bool(ticks))
                self.assertTrue(dialog.backup_button.instate(("disabled",)))
                dialog.close()
            finally:
                self.root.after(20, release.set)
            async def drained(app):
                await app._backups.drain()
                return list(app._settings.data_dir.rglob("*.enc"))
            self.assertEqual(self.operation(drained), [])

    def test_closing_restore_dialog_rolls_back_in_progress_import(self):
        dialog = self.open_dialog()
        self.backup(dialog)
        self.remove_fixture_message()
        dialog.preview_button.invoke()
        self.pump(lambda: not dialog.busy)
        entered, release = threading.Event(), threading.Event()
        original = MessageRepository.save_message_in_transaction
        def delayed(repository, *args, **kwargs):
            result = original(repository, *args, **kwargs)
            entered.set()
            if not release.wait(4):
                raise AssertionError("fixture worker not released")
            return result
        with patch.object(MessageRepository, "save_message_in_transaction", delayed):
            dialog.restore_button.invoke()
            try:
                self.pump(entered.is_set)
                dialog.close()
            finally:
                self.root.after(20, release.set)
            async def drained(app):
                await app._backups.drain()
                with closing(app._database.connect()) as db:
                    return db.execute("SELECT COUNT(*) FROM envelopes").fetchone()[0]
            self.assertEqual(self.operation(drained), 0)

    def test_backup_controls_fit_minimum_chat_and_dialog_sizes(self):
        dialog = self.open_dialog()
        self.root.geometry("920x680")
        dialog.window.geometry("620x460")
        self.root.update()
        dialog.filename.set("a" * 124 + ".enc")
        dialog.backup_button.invoke()
        self.pump(lambda: not dialog.busy)
        self.assertIn("加密備份已建立", dialog.result.get())
        self.root.update()
        self.assertLessEqual(self.window.backup_button.winfo_rootx() + self.window.backup_button.winfo_width(),
                             self.root.winfo_rootx() + self.root.winfo_width())
        for control in (dialog.entry, dialog.backup_button, dialog.preview_button, dialog.restore_button, dialog.refresh_button):
            self.assertGreater(control.winfo_height(), 10)
            self.assertLessEqual(control.winfo_rootx() + control.winfo_width(), dialog.window.winfo_rootx() + dialog.window.winfo_width())
            self.assertLessEqual(control.winfo_rooty() + control.winfo_height(), dialog.window.winfo_rooty() + dialog.window.winfo_height())
