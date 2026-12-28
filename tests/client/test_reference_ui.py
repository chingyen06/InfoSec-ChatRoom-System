"""Real Tk shows packet hints only on the matching unconfirmed Outbox item."""

import unittest
from dataclasses import replace
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from client.application.browser import OutboxRow
from client.application.echo_events import EchoOutcome
from client.application.lifecycle import LifecycleStatus, LifecycleView, MessagingBatch
from client.application.outbox_events import OutboxNotice
from client.domain.echo import EchoStatus
from tests.client.test_chat_ui import ChatUiFixture
from tests.client.test_messages import BOB
from tests.client.test_schema_v2 import PEER_DEVICE


class ReferenceUiTests(ChatUiFixture, unittest.TestCase):
    def seed(self):
        self.ready()
        w = self.window
        sid = w.chat.active_session(BOB, PEER_DEVICE).session_id
        row = OutboxRow(str(uuid4()), BOB, PEER_DEVICE, sid, "sending", 1, None)
        other = OutboxRow(str(uuid4()), str(uuid4()), str(uuid4()), str(uuid4()), "sending", 1, None)
        w.chat.outbox = {row.local_id: row, other.local_id: other}
        w._render_outbox()
        return row, other

    def notice(self, row, *, code="device_revoked"):
        return OutboxNotice(self.window.session.context, row.local_id, row.peer_id, row.recipient_device_id,
                            row.session_id, 1, row.attempts, code)

    def test_hint_changes_only_matching_row_and_keeps_another_selected_message(self):
        row, other = self.seed()
        w = self.window
        w.message_tabs.select(w.outbox_tab)
        w.outbox_tree.selection_set(other.local_id)
        w.chat.remember("local:" + other.local_id, "other message", peer=(other.peer_id, other.recipient_device_id))
        w.select_outbox()
        before = w.details.get()
        epoch, runtime, sessions = w._chat_epoch, w.chat.runtime_id, dict(w.chat.sessions)
        w.message_input.insert("1.0", "keep this draft")
        with patch.object(w.worker, "cancel_channels", wraps=w.worker.cancel_channels) as cancel:
            w._chat_event(self.notice(row))
        cancel.assert_not_called()
        self.assertIn("伺服器提示", w.outbox_tree.set(row.local_id, "狀態"))
        self.assertNotIn("伺服器提示", w.outbox_tree.set(other.local_id, "狀態"))
        self.assertEqual(w.outbox_tree.selection(), (other.local_id,))
        self.assertEqual(w.details.get(), before)
        self.assertEqual(w.message_input.get("1.0", "end-1c"), "keep this draft")
        self.assertEqual((w._chat_epoch, w.chat.runtime_id, w.chat.sessions), (epoch, runtime, sessions))
        self.assertTrue(w._chat_connected)
        w.outbox_tree.selection_set(row.local_id)
        w.select_outbox()
        self.assertIn("device_revoked", w.details.get())
        self.assertIn("未簽章", w.details.get())
        self.assertIn("不代表送達或本機撤銷", w.details.get())

    def test_exact_echo_clears_hint_and_late_notice_cannot_override_confirmation(self):
        row, _ = self.seed()
        w = self.window
        notice = self.notice(row)
        w.message_tabs.select(w.outbox_tab)
        w.outbox_tree.selection_set(row.local_id)
        w._chat_event(notice)
        self.assertIn("未簽章", w.details.get())
        w._chat_event(EchoOutcome(w.session.context, EchoStatus.CONFIRMED, row.local_id, str(uuid4())))
        self.assertNotIn(row.local_id, w.chat.send_notices)
        self.assertNotIn("未簽章", w.details.get())
        self.assertIn("已儲存", w.details.get())
        status = w.status.get()
        w._chat_event(notice)
        self.assertEqual(w.status.get(), status)
        self.assertNotIn(row.local_id, w.chat.send_notices)
        self.assertIn("已儲存", w._send_label(row.local_id, row))

    def test_retry_and_terminal_rows_reject_old_hint_generations(self):
        row, _ = self.seed()
        w = self.window
        notice = self.notice(row)
        w._chat_event(notice)
        w.chat.outbox[row.local_id] = replace(row, attempts=2)
        w.chat.prune_notices()
        w._chat_event(notice)
        self.assertNotIn(row.local_id, w.chat.send_notices)
        w.chat.outbox[row.local_id] = replace(row, state="stored")
        w._chat_event(notice)
        self.assertNotIn(row.local_id, w.chat.send_notices)
        self.assertIn("已儲存", w._send_label(row.local_id, w.chat.outbox[row.local_id]))

    def test_foreign_context_unknown_codes_and_peer_revocation_do_not_leak_remote_text(self):
        row, _ = self.seed()
        w = self.window
        notice = self.notice(row, code="remote-text-that-must-not-display")
        w._chat_event(replace(notice, context=replace(w.session.context, login_id=str(uuid4()))))
        self.assertNotIn(row.local_id, w.chat.send_notices)
        w._chat_event(notice)
        self.assertNotIn(notice.code, w.status.get() + w.transport_notice.get())
        w.chat.forget_peer(row.peer_id, row.recipient_device_id)
        self.assertNotIn(row.local_id, w.chat.send_notices)
        w._chat_event(notice)
        self.assertNotIn(row.local_id, w.chat.send_notices)

    def test_batch_uses_current_rows_before_applying_a_new_items_notice(self):
        row, _ = self.seed()
        w = self.window
        sessions = tuple(w.chat.sessions.values())
        notice = self.notice(row)
        w.chat.outbox.clear()
        update = SimpleNamespace(view=LifecycleView(LifecycleStatus.CONNECTED, w.chat.runtime_id),
            batch=MessagingBatch(w.chat.runtime_id, w.session.context, (notice,)),
            sessions=sessions, outbox=(row,), safety=None, archive_state="locked")
        w._chat_update(update)
        self.assertIs(w.chat.send_notices[row.local_id], notice)
        self.assertIn("伺服器提示", w.outbox_tree.set(row.local_id, "狀態"))
