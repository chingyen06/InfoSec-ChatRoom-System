"""Real Tk stays usable after a synthetic error burst while polling is paused."""

import asyncio
import threading
import unittest
from dataclasses import replace
from unittest.mock import patch

from client.application.diagnostic_events import DiagnosticKind, DiagnosticSummary
from client.application.echo_events import EchoOutcome
from client.application.events import FrameReceived
from client.application.lifecycle import LifecycleStatus
from client.domain.echo import EchoStatus
from tests.client.test_chat_ui import ChatUiFixture
from tests.client.test_messages import BOB
from tests.client.test_schema_v2 import PEER_DEVICE


class PressureUiTests(ChatUiFixture, unittest.TestCase):
    def test_summary_is_visible_without_triggering_unnecessary_history_reads(self):
        self.ready()
        w = self.window
        update = self.operation(lambda app: app.chat_updates()).value
        events = (EchoOutcome(w.session.context, EchoStatus.INVALID),
                  DiagnosticSummary(w.session.context, ((DiagnosticKind.ECHO, 4),)))
        update = replace(update, batch=replace(update.batch, events=events))
        with patch.object(w, "refresh_conversations") as conversations, patch.object(w, "refresh_history") as history:
            w._chat_update(update)
        self.assertIn("已彙整重複提示", w.status.get())
        self.assertIn("4", w.status.get())
        conversations.assert_not_called()
        history.assert_not_called()
        self.assertTrue(w._chat_connected)

    def test_paused_polling_overload_clears_plaintext_and_allows_a_fresh_handshake(self):
        self.ready()
        self.operation(lambda app: app.peer_send("pressure plaintext probe"))
        self.pump(lambda: "pressure plaintext probe" in self.window.chat.text.values())
        runtime = self.window.chat.runtime_id
        finished, outcome = threading.Event(), {}

        async def flood(app):
            try:
                old = app._messaging._run
                for _ in range(300):
                    await app.wires[-1].queue.put(FrameReceived(old.context, "{"))
                deadline = asyncio.get_running_loop().time() + 4
                while app._messaging.view.status != LifecycleStatus.OVERLOADED:
                    if asyncio.get_running_loop().time() >= deadline:
                        raise AssertionError("Synthetic overload did not stop the runtime")
                    await asyncio.sleep(.001)
                outcome["status"] = app._messaging.view.status
                outcome["plaintext_cleared"] = not old.plaintext
            except Exception as error:
                outcome["error"] = type(error).__name__
            finally:
                finished.set()

        self.worker.submit("pressure_fixture", flood)
        # No root.update here: the receive owner must stay bounded without UI drains.
        self.assertTrue(finished.wait(5))
        self.assertNotIn("error", outcome)
        self.assertEqual(outcome["status"], LifecycleStatus.OVERLOADED)
        self.assertTrue(outcome["plaintext_cleared"])
        self.pump(lambda: not self.window._chat_connected and "事件過多" in self.window.connection_status.get())
        self.assertFalse(self.window.chat.text)
        self.assertNotIn("pressure plaintext probe", self.window.details.get())
        self.assertTrue(self.window.send_button.instate(("disabled",)))
        self.assertFalse(self.window.connect_button.instate(("disabled",)))
        self.window.connect_button.invoke()
        self.pump(lambda: self.window._chat_connected)
        self.assertNotEqual(self.window.chat.runtime_id, runtime)
        self.assertIsNone(self.window.chat.active_session(BOB, PEER_DEVICE))
        self.window.handshake_button.invoke()
        self.pump(lambda: self.window.chat.active_session(BOB, PEER_DEVICE) is not None)
        identifier = self.send("fresh runtime after pressure")
        self.pump(lambda: identifier in self.window._confirmed)


if __name__ == "__main__":
    unittest.main()
