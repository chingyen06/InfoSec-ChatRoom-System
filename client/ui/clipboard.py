"""User-triggered Tk clipboard shortcuts and Unicode over the VNC clipboard."""

import json
import os
import re
import tkinter as tk
from tkinter import ttk
import uuid

PREFIX = 'M2CB1:'
MAX_CHARS = 4000


def encode(text, kind='copy', nonce=None):
    # x11vnc detects changes using the length and first 32 bytes only.
    return PREFIX + json.dumps({'nonce': nonce or uuid.uuid4().hex, 'v': 1, 'kind': kind, 'text': text},
                               ensure_ascii=True, separators=(',', ':'))


def decode(value):
    if not value.startswith(PREFIX):
        return value, None
    try:
        payload = json.loads(value[len(PREFIX):])
        if (type(payload) is not dict or payload.get('v') != 1 or
                payload.get('kind') not in ('copy', 'paste', 'paste_applied') or
                type(payload.get('nonce')) is not str or not re.fullmatch('[0-9a-f]{32}', payload['nonce']) or
                type(payload.get('text')) is not str or len(payload['text']) > MAX_CHARS):
            raise ValueError
        return payload['text'], payload
    except (ValueError, TypeError, KeyError):
        raise ValueError('Clipboard data unavailable') from None


class DesktopClipboard:
    def __init__(self, root, *, notify=lambda text: None, use_vnc=None):
        self.root, self.notify = root, notify
        self.use_vnc = os.environ.get('CHAT_CLIENT_CONTAINER') == '1' if use_vnc is None else use_vnc
        self.tag = 'InfoSecClipboard' + uuid.uuid4().hex
        for sequence, callback in (('<Control-c>', self.copy), ('<Control-C>', self.copy), ('<<Copy>>', self.copy),
                                   ('<Control-v>', self.paste), ('<Control-V>', self.paste), ('<<Paste>>', self.paste),
                                   ('<Control-a>', self.select_all), ('<Control-A>', self.select_all)):
            root.bind_class(self.tag, sequence, callback)
        root.bind_class(self.tag, '<Button-1>', self.focus_text, add='+')
        root.bind_all('<Map>', self.mapped, add='+')
        self.attach(root)

    def attach(self, widget):
        if isinstance(widget, (tk.Text, tk.Entry, ttk.Entry, ttk.Treeview)):
            tags = widget.bindtags()
            if self.tag not in tags:
                widget.bindtags((self.tag, *tags))
        for child in widget.children.values():
            self.attach(child)

    def mapped(self, event):
        if isinstance(event.widget, tk.Misc):
            self.attach(event.widget)

    def focus_text(self, event):
        if isinstance(event.widget, (tk.Text, tk.Entry, ttk.Entry, ttk.Treeview)):
            if self.use_vnc:
                # The container has no window manager to restore X input focus
                # after a modal closes. Reclaim it only on an explicit click.
                event.widget.focus_force()
            else:
                event.widget.focus_set()

    @staticmethod
    def select_all(event):
        widget = event.widget
        if isinstance(widget, tk.Text):
            widget.tag_add('sel', '1.0', 'end-1c')
            widget.mark_set('insert', 'end-1c')
        elif isinstance(widget, (tk.Entry, ttk.Entry)):
            widget.selection_range(0, 'end')
            widget.icursor('end')
        else:
            return
        return 'break'

    def copy(self, event):
        widget = event.widget
        try:
            if isinstance(widget, tk.Text):
                if not widget.tag_ranges('sel'):
                    return 'break'
                value = widget.get('sel.first', 'sel.last')
            elif isinstance(widget, (tk.Entry, ttk.Entry)):
                if widget.cget('show'):
                    self.notify('密碼與解鎖密語欄位不提供複製。')
                    return 'break'
                if not widget.selection_present():
                    return 'break'
                value = widget.tk.call('string', 'range', widget.get(), widget.index('sel.first'),
                                       widget.index('sel.last') - 1)
            elif isinstance(widget, ttk.Treeview):
                value = '\n'.join('\t'.join(map(str, widget.item(row, 'values'))) for row in widget.selection())
            else:
                return 'break'
            if not value or len(value) > MAX_CHARS:
                self.notify('請選取要複製的文字，一次最多 4000 字。')
                return 'break'
            self.root.clipboard_clear()
            self.root.clipboard_append(encode(value) if self.use_vnc else value)
        except tk.TclError:
            self.notify('目前選取的內容無法複製。')
        return 'break'

    def paste(self, event):
        widget = event.widget
        try:
            if isinstance(widget, ttk.Treeview) or str(widget.cget('state')) in ('disabled', 'readonly'):
                return 'break'
            if isinstance(widget, ttk.Entry) and (widget.instate(('disabled',)) or widget.instate(('readonly',))):
                return 'break'
            value, payload = decode(self.root.clipboard_get())
            if len(value) > MAX_CHARS or '\x00' in value:
                self.notify('一次最多貼上 4000 字，且不可包含空字元。')
                return 'break'
            if isinstance(widget, tk.Text):
                if widget.tag_ranges('sel'):
                    widget.delete('sel.first', 'sel.last')
                widget.insert('insert', value)
                widget.see('insert')
            elif isinstance(widget, (tk.Entry, ttk.Entry)):
                if widget.selection_present():
                    widget.delete('sel.first', 'sel.last')
                widget.insert('insert', value)
            else:
                return 'break'
            if self.use_vnc and payload and payload['kind'] == 'paste':
                self.root.clipboard_clear()
                self.root.clipboard_append(encode(value, 'paste_applied', payload['nonce']))
        except (tk.TclError, ValueError):
            self.notify('剪貼簿內容目前無法貼上，請重新複製後再試。')
        return 'break'
