"""Main-thread controls for independent history authorization."""

import tkinter as tk
from tkinter import messagebox, simpledialog, ttk

from client.application.auth import AuthenticatedResult


_LABELS = {"enabled": "副本已啟用", "read_only": "副本唯讀", "failed": "副本保存異常",
           "locked": "歷史副本", "revoked": "歷史副本"}
_CONSENT = ("僅本次解鎖期間保存新訊息，副本自保存起可讀 30 天。\n"
            "取得副本金鑰的人即使沒有原連線金鑰，也可能讀取歷史。\n"
            "解鎖時備份會包含加密副本，金鑰另存本機。請自行刪除舊備份。")
_PROMPTS = {
    "create": "建立獨立副本金鑰並啟用？\n" + _CONSENT,
    "enable": "啟用歷史副本？\n" + _CONSENT,
    "rotate": "輪替後切換為唯讀。舊金鑰只供讀取未到期副本。繼續？",
    "revoke": "永久撤銷所有副本金鑰並刪除此裝置的副本？舊備份不會被刪除，已外洩的資料無法收回。",
}


class ArchiveControls:
    def __init__(self, window, header):
        self.window = window
        self.state = "locked"
        self.pending = self.expires = None
        self.button = ttk.Menubutton(header, text="歷史副本", state="disabled")
        menu = tk.Menu(self.button, tearoff=False)
        for action, label in (("create", "首次建立並啟用"), ("enable", "解鎖並啟用保存"),
                              ("read", "僅解鎖閱讀"), ("lock", "停止保存並鎖定"),
                              ("rotate", "輪替副本金鑰"), ("revoke", "撤銷並刪除副本")):
            menu.add_command(label=label, command=lambda a=action: self.change(a))
        self.button.configure(menu=menu)
        self.button.grid(row=0, column=5, rowspan=2, padx=(8, 0))

    def clear(self):
        if self.expires is not None:
            self.window.details.set("歷史副本已關閉。")
            self.expires = None

    def refresh(self, safety):
        if not safety or not safety.can_manage_backup_key:
            self.clear()
            self.state = "locked"
        available = safety and safety.can_manage_backup_key and self.pending is None
        self.button.configure(state="normal" if available else "disabled", text=_LABELS[self.state])

    def change(self, action):
        w = self.window
        if not w.session or self.button.instate(("disabled",)):
            return
        origin = w.session.context
        if action in _PROMPTS and not messagebox.askokcancel("歷史副本", _PROMPTS[action], parent=w.root):
            return
        secret = None
        if action != "lock":
            value = simpledialog.askstring("歷史副本", "輸入獨立副本密碼（至少 12 位元組，勿沿用裝置密碼）",
                                           show="●", parent=w.root)
            if value is None:
                return
            if not 12 <= len(value.encode()) <= 1024:
                w.status.set("副本密碼長度須為 12 至 1024 位元組。")
                return
            if action == "create" and value != simpledialog.askstring(
                    "歷史副本", "再次輸入副本密碼", show="●", parent=w.root):
                w.status.set("密碼不一致，未建立副本。")
                return
            secret = value.encode()
        if not w.session or w.session.context != origin or self.button.instate(("disabled",)):
            return
        self.pending = origin
        self.clear()
        w.worker.cancel_channels("chat_content")
        w._close_recovery()
        w._chat_controls()
        w.status.set("正在更新歷史副本…")
        w.worker.submit("archive_change", lambda app: app.manage_archive(
            origin=origin, action=action, secret=secret, confirmed=True), report_discard=True)

    def reply(self, reply):
        origin, self.pending = self.pending, None
        w = self.window
        if not w.session or w.session.context != origin:
            return
        if reply.notice and reply.notice.login_required:
            w.logout()
            return
        result = reply.value
        valid = isinstance(result, AuthenticatedResult) and result.context == origin
        state = result.value if valid else "unavailable"
        self.state = state if state in _LABELS else "locked"
        w.status.set({"enabled": "已啟用，僅保存啟用後最近 30 天的副本。",
                      "read_only": "已解鎖閱讀，不保存新副本。", "locked": "已鎖定並停止保存。",
                      "revoked": "已撤銷副本金鑰並移除本機副本。"}.get(state, "副本操作未確認，請檢查密碼與裝置狀態。"))
        w._chat_controls()
