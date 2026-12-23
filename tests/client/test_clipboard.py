"""Actual Tk shortcuts and VNC clipboard Unicode framing, without disk storage."""

import tkinter as tk
from tkinter import ttk
import unittest

from client.ui.clipboard import DesktopClipboard, PREFIX, decode, encode


class ClipboardTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError:
            self.skipTest('Tk display unavailable')
        self.root.attributes('-alpha', 0.0)
        self.notices = []
        self.clipboard = DesktopClipboard(self.root, use_vnc=True, notify=self.notices.append)
        self.addCleanup(self.root.destroy)

    def widget(self, kind=ttk.Entry, **options):
        widget = kind(self.root, **options)
        widget.pack()
        self.root.update()
        widget.focus_force()
        self.root.update()
        return widget

    def press(self, widget, key):
        widget.event_generate('<Control-' + key + '>')
        self.root.update()

    def set_clipboard(self, value):
        self.root.clipboard_clear()
        self.root.clipboard_append(value)

    def test_copy_entry_chinese_and_emoji_uses_ascii_and_fresh_nonce(self):
        field = self.widget()
        field.insert(0, '中文複製🙂')
        self.press(field, 'A')
        self.press(field, 'c')
        first = self.root.clipboard_get()
        self.assertTrue(first.isascii())
        self.assertEqual(decode(first)[0], '中文複製🙂')
        self.press(field, 'c')
        second = self.root.clipboard_get()
        self.assertEqual(decode(second)[0], '中文複製🙂')
        self.assertNotEqual(decode(first)[1]['nonce'], decode(second)[1]['nonce'])
        self.assertNotEqual(first[:32], second[:32])

    def test_readonly_text_fingerprints_can_be_selected_and_copied(self):
        field = self.widget(tk.Text, height=2)
        field.insert('1.0', 'X25519: ' + 'a' * 64 + '\nEd25519: ' + 'b' * 64)
        field.configure(state='disabled')
        self.press(field, 'a')
        self.press(field, 'c')
        self.assertEqual(decode(self.root.clipboard_get())[0], field.get('1.0', 'end-1c'))

    def test_paste_unicode_newlines_and_tabs_is_literal_and_acknowledged(self):
        field = self.widget(tk.Text, height=3)
        value = '中文第一行\n\t第二行🙂'
        self.set_clipboard(encode(value, 'paste', 'a' * 32))
        self.press(field, 'v')
        self.assertEqual(field.get('1.0', 'end-1c'), value)
        text, result = decode(self.root.clipboard_get())
        self.assertEqual((text, result['kind'], result['nonce']), (value, 'paste_applied', 'a' * 32))

    def test_paste_entry_replaces_selection_without_running_return_binding(self):
        field = self.widget()
        field.insert(0, 'replace this')
        self.press(field, 'a')
        submitted = []
        field.bind('<Return>', lambda event: submitted.append(True))
        self.set_clipboard(encode('中文貼上', 'paste'))
        self.press(field, 'v')
        self.assertEqual(field.get(), '中文貼上')
        self.assertEqual(submitted, [])

    def test_masked_entry_copy_preserves_previous_clipboard(self):
        field = self.widget(show='●')
        field.insert(0, 'not-a-real-password')
        self.set_clipboard('keep previous clipboard')
        self.press(field, 'a')
        self.press(field, 'c')
        self.assertEqual(self.root.clipboard_get(), 'keep previous clipboard')
        self.assertTrue(self.notices)

    def test_disabled_and_malformed_clipboard_do_not_modify_text(self):
        field = self.widget()
        field.insert(0, 'keep')
        field.configure(state='readonly')
        self.set_clipboard(encode('replace', 'paste'))
        self.press(field, 'v')
        self.assertEqual(field.get(), 'keep')
        field.configure(state='normal')
        self.set_clipboard(PREFIX + '{invalid')
        self.press(field, 'v')
        self.assertEqual(field.get(), 'keep')
        self.assertTrue(self.notices)
