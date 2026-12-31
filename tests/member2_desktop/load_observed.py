"""Read-only coordinates, heartbeat and process resources for the isolated UI gate."""

import json
import hashlib
import os
from pathlib import Path
import resource
import threading
import time

from tests.member2_desktop.observed_ui import ObservedWindow, rectangle
from client.application.messaging_events import PlaintextReceived


class LoadWindow(ObservedWindow):
    def __init__(self, *args, **kwargs):
        self.callback_errors = []
        self.last_observation = time.monotonic()
        self.max_gap = 0
        self.received_hashes = []
        self.max_batch_events = 0
        super().__init__(*args, **kwargs)
        original = self.root.report_callback_exception

        def report(kind, error, traceback):
            self.callback_errors.append(kind.__name__)
            original(kind, error, traceback)

        self.root.report_callback_exception = report

    def _chat_event(self, event):
        super()._chat_event(event)
        if isinstance(event, PlaintextReceived):
            self.received_hashes.append(hashlib.sha256(event.plaintext).hexdigest())
            del self.received_hashes[:-128]

    def _chat_update(self, update):
        self.max_batch_events = max(self.max_batch_events, len(update.batch.events))
        super()._chat_update(update)

    def observe(self):
        if self._closed:
            return
        now = time.monotonic()
        self.max_gap = max(self.max_gap, now - self.last_observation)
        self.last_observation = now
        super().observe()
        target = Path('/data/client/desktop-observation.json')
        value = json.loads(target.read_text())
        usage = resource.getrusage(resource.RUSAGE_SELF)
        rss = next(int(line.split()[1]) for line in Path('/proc/self/status').read_text().splitlines()
                   if line.startswith('VmRSS:'))
        conversations = {}
        for row in self.conversation_tree.get_children():
            box = self.conversation_tree.bbox(row)
            if box:
                x, y, w, h = box
                conversations[row] = {'x': self.conversation_tree.winfo_rootx() + x,
                    'y': self.conversation_tree.winfo_rooty() + y, 'w': w, 'h': h,
                    'visible': True, 'enabled': True,
                    'label': self.conversation_tree.set(row, '對象')}
        # Do not inspect keys, credentials, ciphertext or the worker's application.
        value.update(connection_status=self.connection_status.get(), peer_status=self.peer_status.get(),
            callback_errors=list(self.callback_errors), conversations=conversations,
            received_hashes=list(self.received_hashes), max_batch_events=self.max_batch_events,
            metrics={'cpu_seconds': usage.ru_utime + usage.ru_stime, 'rss_kib': rss,
                     'peak_rss_kib': usage.ru_maxrss, 'threads': threading.active_count(),
                     'max_heartbeat_gap_seconds': self.max_gap},
            receive_status_count=len(self.chat.receive_status), text_count=len(self.chat.text))
        value['controls']['refresh_history_button'] = rectangle(self.refresh_history_button)
        # Publish a separate snapshot: readers must never see the base observer's
        # intermediate snapshot without the load-specific fields.
        target = target.with_name('load-observation.json')
        temporary = target.with_suffix('.tmp')
        temporary.write_text(json.dumps(value))
        temporary.replace(target)

    def close(self):
        if not self._closed:
            Path('/data/client/window-close.json').write_text(json.dumps({
                'pid': os.getpid(), 'callback_errors': list(self.callback_errors),
                'explicit_window_close': True}))
        super().close()


def main():
    if os.environ.get('M2_UI_LOAD_FIXTURE') != '1':
        raise SystemExit('Use only the disposable M2 UI load stack')
    import client.ui.window
    from client.ui.__main__ import main as entry
    client.ui.window.BrowserWindow = LoadWindow
    return entry()


if __name__ == '__main__':
    raise SystemExit(main())
