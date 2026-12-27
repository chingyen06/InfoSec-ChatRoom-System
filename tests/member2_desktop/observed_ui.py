"""Read-only desktop observation for noVNC tests; no command or application port."""

import hashlib
import json
import os
from pathlib import Path
import re
import time
import uuid
import tkinter as tk
from tkinter import ttk

from client.ui.window import BrowserWindow


def rectangle(widget):
    return {"x": widget.winfo_rootx(), "y": widget.winfo_rooty(), "w": widget.winfo_width(),
            "h": widget.winfo_height(), "visible": bool(widget.winfo_viewable()),
            "enabled": not widget.instate(("disabled",)) if isinstance(widget, ttk.Widget) else True}


class ObservedWindow(BrowserWindow):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.instance = uuid.uuid4().hex
        self.root.after(150, self.observe)

    def observe(self):
        if self._closed:
            return
        controls, rows, own_rows, tabs, buttons = {}, {}, {}, {}, {}

        def traverse(widget):
            if widget.winfo_viewable():
                if isinstance(widget, ttk.Notebook):
                    positions = {}
                    for x in range(2, widget.winfo_width(), 4):
                        try:
                            index = widget.index("@%d,10" % x)
                            positions.setdefault(index, []).append(x)
                        except tk.TclError:
                            pass
                    for index, positions_x in positions.items():
                        label = widget.tab(index, "text")
                        tabs[label] = {"x": widget.winfo_rootx() + positions_x[len(positions_x)//2],
                                       "y": widget.winfo_rooty() + 10, "w": 1, "h": 1,
                                       "visible": True, "enabled": True}
                if isinstance(widget, ttk.Entry) and str(widget.cget("textvariable")) == str(self.peer_username):
                    controls["peer_entry"] = rectangle(widget)
                if isinstance(widget, (ttk.Button, ttk.Checkbutton)):
                    buttons[str(widget.cget("text"))] = rectangle(widget)
                for child in widget.children.values():
                    traverse(child)
        try:
            traverse(self.root)
            def native_buttons(path):
                for child in self.root.tk.splitlist(self.root.tk.call("winfo", "children", path)):
                    if "__tk__messagebox" in child and self.root.tk.call("winfo", "class", child) in ("TButton", "Button"):
                        label = str(self.root.tk.call(child, "cget", "-text"))
                        buttons[label] = {key: int(self.root.tk.call("winfo", name, child))
                            for key, name in (("x", "rootx"), ("y", "rooty"), ("w", "width"), ("h", "height"))}
                        buttons[label].update(
                            visible=bool(int(self.root.tk.call("winfo", "viewable", child))),
                            enabled=str(self.root.tk.call(child, "cget", "-state")) != "disabled")
                    native_buttons(child)
            native_buttons(self.root._w)
            for index, entry in enumerate(self.login_entries):
                controls[("server_entry", "username", "password")[index]] = rectangle(entry)
            for name in ("login_button", "register_button", "logout_button", "connect_button", "stop_button",
                         "safety_refresh_button", "device_keys_button", "initialize_button", "own_trust_button",
                         "peer_trust_button", "prepare_button", "handshake_button", "open_button", "send_button",
                         "message_input"):
                controls[name] = rectangle(getattr(self, name))
            for row_id in self.peer_devices.get_children():
                box = self.peer_devices.bbox(row_id)
                if box:
                    x, y, w, h = box
                    rows[row_id] = {"x": self.peer_devices.winfo_rootx()+x, "y": self.peer_devices.winfo_rooty()+y,
                                    "w": w, "h": h, "visible": True, "enabled": True}
            dialogs = {}
            for row_id in self.own_devices.get_children():
                box = self.own_devices.bbox(row_id)
                if box:
                    x, y, w, h = box
                    own_rows[row_id] = {"x": self.own_devices.winfo_rootx()+x, "y": self.own_devices.winfo_rooty()+y,
                                        "w": w, "h": h, "visible": True, "enabled": True}
            for kind, dialog in (("keys", self._device_keys_dialog), ("trust", self._trust_dialog),
                                 ("revocation", self._revocation_dialog)):
                if dialog is None or dialog.closed:
                    continue
                data = {"busy": dialog.busy, "controls": {}, "result": dialog.result.get()}
                for name in ("unlock_button", "create_button", "initialize_button", "refresh_button", "approve_button",
                             "check", "confirm_check", "server_check", "revoke_button", "local_revoke_button"):
                    if hasattr(dialog, name):
                        data["controls"][name] = rectangle(getattr(dialog, name))
                if kind in ("keys", "trust"):
                    data["entries"] = [rectangle(entry) for entry in dialog.entries]
                if kind == "keys":
                    data["state"] = dialog.view.status if dialog.view else None
                elif kind == "trust":
                    # Independent evidence is read only from this desktop's displayed LOCAL fingerprints.
                    data["local_fingerprints"] = re.findall(r"[0-9a-f]{64}", dialog.local.get())
                    data["peer_state"] = dialog.inspection.row.state if dialog.inspection else None
                    data["state"] = dialog.view.status if dialog.view else None
                    for widget in next(iter(dialog.window.children.values())).children.values():
                        if isinstance(widget, tk.Text) and widget.get("1.0", "end-1c") == dialog.local.get():
                            data["local_copy_rect"] = rectangle(widget)
                            break
                else:
                    data["accepted"] = dialog.view.accepted if dialog.view else False
                    data["keys"] = dialog.view.keys if dialog.view else False
                dialogs[kind] = data
            info = self._device_info_dialog
            if info is not None and not info.closed:
                dialogs["device_info"] = {"local_id": info.local_id.get(), "selected_id": info.selected_id.get(),
                    "entries": [rectangle(entry) for entry in info.entries], "close": rectangle(info.close_button)}
            value = {"pid": os.getpid(), "instance": self.instance, "time": time.time(), "controls": controls, "tabs": tabs, "buttons": buttons,
                "own_rows": own_rows,
                "rows": rows, "dialogs": dialogs, "username": self.session.username if self.session else None,
                "device": self.session.context.device_id if self.session else None,
                "selected_peer": self.selected_peer,
                "safety": self._safety.state if self._safety else None, "runtime": self.chat.runtime_id,
                "status": self.status.get(), "connected": self._chat_connected,
                "transport_notice": self.transport_notice.get(),
                "active_sessions": [sid for sid, session in self.chat.sessions.items() if session.state == "active"],
                "sessions": sorted(self.chat.sessions), "trusted": dict(self._peer_trust_states),
                "text_hashes": [hashlib.sha256(text.encode()).hexdigest() for text in self.chat.text.values()],
                "message_input_hash": hashlib.sha256(self.message_input.get("1.0", "end-1c").encode()).hexdigest(),
                "outbox": [row.state for row in self.chat.outbox.values()],
                "outbox_states": {key: row.state for key, row in self.chat.outbox.items()},
                "history_count": len(self.history_rows),
                "history_preview_hashes": [hashlib.sha256(self.history_tree.set(mid, "類型").encode()).hexdigest()
                    for mid in self.history_tree.get_children()],
                "details_missing_keys": "缺少可用金鑰" in self.details.get()}
            value["history_rows"] = {}
            for row_id in self.history_tree.get_children():
                box = self.history_tree.bbox(row_id)
                if box:
                    x, y, w, h = box
                    value["history_rows"][row_id] = {"x": self.history_tree.winfo_rootx()+x,
                        "y": self.history_tree.winfo_rooty()+y, "w": w, "h": h, "visible": True, "enabled": True}
            target = Path("/data/client/desktop-observation.json")
            temporary = target.with_suffix(".tmp")
            temporary.write_text(json.dumps(value), encoding="utf-8")
            temporary.replace(target)
        except tk.TclError:
            return
        self.root.after(150, self.observe)


def main():
    import client.ui.window
    from client.ui.__main__ import main as entry
    client.ui.window.BrowserWindow = ObservedWindow
    return entry()


if __name__ == "__main__":
    raise SystemExit(main())
