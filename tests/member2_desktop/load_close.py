"""Send the normal X11 WM_DELETE_WINDOW event; no application command channel."""

import ctypes as c
import os
import re
import subprocess


assert os.environ.get('M2_UI_LOAD_FIXTURE') == '1'
tree = subprocess.check_output(['xwininfo', '-root', '-tree'], text=True)
match = re.search(r'(0x[0-9a-f]+) "InfoSec Chat"', tree)
assert match, 'Desktop window not found'
window = int(match[1], 16)


class Message(c.Structure):
    _fields_ = [('type', c.c_int), ('serial', c.c_ulong), ('send_event', c.c_int),
                ('display', c.c_void_p), ('window', c.c_ulong), ('message_type', c.c_ulong),
                ('format', c.c_int), ('data', c.c_long * 5)]


class Event(c.Union):
    _fields_ = [('message', Message), ('padding', c.c_long * 24)]


x = c.CDLL('libX11.so.6')
x.XOpenDisplay.argtypes, x.XOpenDisplay.restype = [c.c_char_p], c.c_void_p
x.XInternAtom.argtypes, x.XInternAtom.restype = [c.c_void_p, c.c_char_p, c.c_int], c.c_ulong
x.XSendEvent.argtypes = [c.c_void_p, c.c_ulong, c.c_int, c.c_long, c.POINTER(Event)]
x.XFlush.argtypes = [c.c_void_p]
x.XCloseDisplay.argtypes = [c.c_void_p]
display = x.XOpenDisplay(None)
assert display
event = Event()
event.message = Message(33, 0, 1, display, window,
                        x.XInternAtom(display, b'WM_PROTOCOLS', 0), 32,
                        (c.c_long * 5)(x.XInternAtom(display, b'WM_DELETE_WINDOW', 0), 0, 0, 0, 0))
assert x.XSendEvent(display, window, 0, 0, c.byref(event))
x.XFlush(display)
x.XCloseDisplay(display)
