"""Read-only recovery widgets and ciphertext metadata for the disposable UI gate."""

import hashlib
from contextlib import closing
import json
import os
from pathlib import Path
import sqlite3
import tkinter as tk
from tkinter import ttk

from tests.member2_desktop.load_observed import LoadWindow
from tests.member2_desktop.observed_ui import rectangle


def database_snapshot():
    path = Path('/data/client/client.sqlite3')
    if not path.exists():
        return {}
    with closing(sqlite3.connect('file:' + str(path) + '?mode=ro', uri=True, timeout=.05)) as db:
        tables = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        result = {}
        for name in ('envelopes', 'outbox', 'encrypted_history'):
            if name in tables:
                rows = db.execute('SELECT * FROM ' + name + ' ORDER BY rowid').fetchall()
                data = json.dumps(rows, default=lambda blob: hashlib.sha256(blob).hexdigest()).encode()
                result[name] = {'count': len(rows), 'sha256': hashlib.sha256(data).hexdigest()}
        if 'encrypted_history' in tables:
            result['captured'] = dict(db.execute('SELECT message_id,captured FROM encrypted_history'))
        if 'envelopes' in tables:
            columns = ('message_id,type,version,sender_id,recipient_id,sender_device_id,recipient_device_id,'
                       'ciphertext,nonce,sequence,signature,created_at,extensions_json')
            result['packets'] = {row[0]: hashlib.sha256(json.dumps(row).encode()).hexdigest()
                                 for row in db.execute('SELECT ' + columns + ' FROM envelopes')}
        return result


class RecoveryWindow(LoadWindow):
    def observe(self):
        if self._closed:
            return
        super().observe()
        source = Path('/data/client/load-observation.json')
        value = json.loads(source.read_text())
        for name in ('backup_key_button', 'backup_button'):
            value['controls'][name] = rectangle(getattr(self, name))
        value['controls']['archive_menu'] = rectangle(self.archive.button)
        value['archive_state'] = self.archive.state
        value['archive_choices'] = {}
        menu = self.root.nametowidget(str(self.archive.button.cget('menu')))
        if menu.winfo_viewable():
            last = menu.index('end')
            for index in range(last + 1):
                top = menu.yposition(index)
                bottom = menu.yposition(index + 1) if index < last else menu.winfo_height() - 2
                value['archive_choices'][str(menu.entrycget(index, 'label'))] = {
                    'x': menu.winfo_rootx() + 2, 'y': menu.winfo_rooty() + top,
                    'w': menu.winfo_width() - 4, 'h': bottom - top, 'visible': True, 'enabled': True}
        value['controls']['peer_tree'] = rectangle(self.peer_devices)
        value['peer_device_ids'] = list(self.peer_devices.get_children())
        value['peer_selection'] = list(self.peer_devices.selection())
        value['archive_displayed'] = self.details.get().startswith('本機加密副本')
        value['details_hash'] = hashlib.sha256(self.details.get().encode()).hexdigest()
        value['details_content_hash'] = hashlib.sha256(self.details.get().split('\n', 1)[-1].encode()).hexdigest()
        value['simple_entries'], value['modal_text'] = [], []

        def widgets(widget):
            if not widget.winfo_viewable():
                return
            if widget.winfo_class() == 'Entry':
                value['simple_entries'].append({**rectangle(widget), 'length': len(widget.get()),
                                                 'masked': bool(widget.cget('show'))})
            if isinstance(widget, (tk.Button, ttk.Button)):
                value['buttons'][str(widget.cget('text'))] = rectangle(widget)
            for child in widget.children.values():
                widgets(child)
        widgets(self.root)

        def native(path):
            for child in self.root.tk.splitlist(self.root.tk.call('winfo', 'children', path)):
                if '__tk__messagebox' in child and child.endswith('.msg'):
                    value['modal_text'].append(str(self.root.tk.call(child, 'cget', '-text')))
                native(child)
        native(self.root._w)
        dialog = self._recovery_dialog
        value['recovery'], value['transfer'] = None, None
        if dialog is not None and not dialog.closed:
            value['recovery'] = {'busy': dialog.busy, 'ready': dialog.ready,
                'result': dialog.result.get(), 'filename': dialog.filename.get(), 'preview': dialog.preview_id is not None,
                'entry': rectangle(dialog.entry), 'buttons': {name: rectangle(getattr(dialog, name)) for name in
                    ('backup_button', 'preview_button', 'restore_button', 'refresh_button', 'transfer_button')}}
            transfer = dialog.transfer
            if transfer is not None:
                output = transfer.output.get('1.0', 'end-1c')
                value['transfer'] = {'stage': transfer.stage, 'busy': transfer.busy,
                    'hint': transfer.hint.get(), 'input': rectangle(transfer.input), 'output': rectangle(transfer.output),
                    'output_length': len(output), 'output_hash': hashlib.sha256(output.encode()).hexdigest(),
                    'input_length': len(transfer.input.get('1.0', 'end-1c')),
                    'input_hash': hashlib.sha256(transfer.input.get('1.0', 'end-1c').encode()).hexdigest(),
                    'cancel': rectangle(transfer.cancel),
                    'buttons': {str(button.cget('text')): rectangle(button)
                                for button in transfer.actions.winfo_children()},
                    'window': rectangle(transfer.window)}
        try:
            value['database'] = database_snapshot()
        except sqlite3.Error:
            value['database'] = None
        target = source.with_name('recovery-observation.json')
        temporary = target.with_suffix('.tmp')
        temporary.write_text(json.dumps(value))
        temporary.replace(target)


def main():
    if os.environ.get('M2_RECOVERY_UI_FIXTURE') != '1':
        raise SystemExit('Use only the disposable M2 recovery UI stack')
    import client.ui.window
    from client.ui.__main__ import main as entry
    client.ui.window.BrowserWindow = RecoveryWindow
    return entry()


if __name__ == '__main__':
    raise SystemExit(main())
