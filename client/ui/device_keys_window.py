"""Dedicated unlock input stays in Tk only until submission; replies are metadata."""

import tkinter as tk
import uuid
from dataclasses import dataclass, replace
from tkinter import messagebox, ttk

from client.application.auth import AuthenticatedResult
from client.application.browser import SessionView
from client.application.device_keys import DeviceKeyStatus


LABELS = {
    DeviceKeyStatus.NOT_CONFIGURED: "正式裝置金鑰操作尚未設定。",
    DeviceKeyStatus.LOCKED: "金鑰已鎖定，請輸入獨立解鎖密語。",
    DeviceKeyStatus.MISSING: "未找到本機金鑰；首次使用可明確建立。",
    DeviceKeyStatus.UNBOUND: "金鑰已解鎖；尚未初始化及註冊裝置。",
    DeviceKeyStatus.UNLOCKED: "本機金鑰已解鎖；可重新核對並初始化裝置。",
    DeviceKeyStatus.CREATED: "金鑰已建立；請初始化本機裝置，尚未傳送註冊。",
    DeviceKeyStatus.REVOKED: "本機裝置已撤銷，不能解鎖續用或補建。",
    DeviceKeyStatus.CORRUPT: "金鑰資料無法驗證，已停止操作，不會補建。",
    DeviceKeyStatus.UNLOCK_FAILED: "無法解鎖，請確認獨立密語；不會產生替代金鑰。",
    DeviceKeyStatus.REPLACEMENT_BLOCKED: "已有本機金鑰建立紀錄；請解鎖原金鑰，不會補建。",
    DeviceKeyStatus.STORAGE_FAILED: "無法讀寫本機裝置紀錄，已停止操作。",
    DeviceKeyStatus.FAILED: "無法使用安全金鑰儲存，請確認設定。",
    DeviceKeyStatus.DEVICE_UNAVAILABLE: "裝置回報不可用；請解鎖原金鑰後重新核對，不代表已永久撤銷本機金鑰。",
}


@dataclass(frozen=True, slots=True, repr=False)
class DeviceKeyReply:
    dialog_id: str
    result: object


class DeviceKeysDialog:
    def __init__(self, parent):
        self.parent, self.worker = parent, parent.worker
        self.context, self.dialog_id = parent.session.context, str(uuid.uuid4())
        self.closed, self.busy, self.operation = False, False, None
        self.view = None
        self.window = tk.Toplevel(parent.root)
        self.window.title("本機裝置金鑰")
        self.window.transient(parent.root)
        self.window.geometry("640x430")
        self.window.minsize(590, 410)
        frame = ttk.Frame(self.window, padding=16)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)
        self.name, self.secret, self.confirm = tk.StringVar(value="本機裝置"), tk.StringVar(), tk.StringVar()
        self.result, self.local = tk.StringVar(value="正在查詢本機狀態…"), tk.StringVar()
        ttk.Label(frame, text="使用獨立於登入密碼的解鎖密語；只保留於本次登入。",
                  wraplength=590).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))
        self.entries = []
        for row, (label, variable) in enumerate((("裝置名稱", self.name), ("獨立解鎖密語", self.secret),
                                                ("再次輸入（首次建立）", self.confirm)), 1):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=5)
            entry = ttk.Entry(frame, textvariable=variable, show="" if variable is self.name else "●")
            entry.grid(row=row, column=1, sticky="ew", pady=5)
            self.entries.append(entry)
        actions = ttk.Frame(frame)
        actions.grid(row=4, column=0, columnspan=2, sticky="ew", pady=10)
        self.unlock_button = ttk.Button(actions, text="解鎖／檢查", command=self.unlock)
        self.create_button = ttk.Button(actions, text="首次建立金鑰", command=self.create)
        self.lock_button = ttk.Button(actions, text="鎖定", command=self.lock)
        for button in (self.unlock_button, self.create_button, self.lock_button):
            button.pack(side="left", padx=(0, 8))
        ttk.Label(frame, textvariable=self.result, wraplength=590).grid(row=5, column=0, columnspan=2, sticky="w", pady=6)
        ttk.Label(frame, textvariable=self.local, wraplength=590, style="Muted.TLabel").grid(row=6, column=0, columnspan=2, sticky="w")
        footer = ttk.Frame(frame)
        footer.grid(row=7, column=0, columnspan=2, sticky="ew", pady=16)
        self.initialize_button = ttk.Button(footer, text="初始化本機裝置", command=parent.initialize_device)
        self.initialize_button.pack(side="left")
        self.refresh_button = ttk.Button(footer, text="重新檢查", command=self.refresh)
        self.refresh_button.pack(side="left", padx=8)
        ttk.Button(footer, text="關閉／取消操作", command=self.close).pack(side="right")
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()

    def _clear_input(self):
        self.secret.set("")
        self.confirm.set("")

    def controls(self):
        usable = self.view is not None and self.view.status is not DeviceKeyStatus.NOT_CONFIGURED
        for button in (self.unlock_button, self.refresh_button):
            button.configure(state="normal" if not self.busy and usable and self.view.status is not DeviceKeyStatus.REVOKED else "disabled")
        self.refresh_button.configure(state="disabled" if self.busy else "normal")
        self.create_button.configure(state="normal" if not self.busy and self.view and self.view.can_create else "disabled")
        self.lock_button.configure(state="normal" if not self.busy and self.view and self.view.unlocked else "disabled")
        self.initialize_button.configure(state="normal" if not self.busy and self.view and self.view.unlocked
            and self.view.status in (DeviceKeyStatus.CREATED, DeviceKeyStatus.UNBOUND, DeviceKeyStatus.UNLOCKED,
                                     DeviceKeyStatus.DEVICE_UNAVAILABLE) else "disabled")
        for entry in self.entries:
            entry.configure(state="disabled" if self.busy else "normal")

    def submit(self, operation, call):
        if self.closed or self.busy:
            return
        self.busy, self.operation = True, operation
        if operation != "view":
            self.parent._close_recovery()
            self.parent._clear_chat()
            self.parent._invalidate_safety()
            self.context = replace(self.context, device_id=None)
            self.parent.session = replace(self.parent.session, context=self.context)
            self.parent.initialize_button.configure(state="disabled")
        self.controls()
        dialog_id = self.dialog_id

        async def invoke(app):
            return DeviceKeyReply(dialog_id, await call(app))

        self.worker.submit("device_keys_operation", invoke, report_discard=True)

    def refresh(self):
        origin = self.context
        self.submit("view", lambda app: app.device_key_view(origin=origin))

    def _input(self, creating=False):
        secret, confirmation = self.secret.get(), self.confirm.get()
        self._clear_input()
        try:
            encoded = secret.encode("utf-8")
        except UnicodeError:
            encoded = b""
        if not 1 <= len(encoded) <= 1024 or (creating and secret != confirmation):
            self.result.set("解鎖密語不可空白或過長；首次建立時兩次輸入須相同。")
            return None
        return encoded

    def unlock(self):
        if self.unlock_button.instate(("disabled",)):
            return
        secret = self._input()
        if secret is not None:
            origin = self.context
            self.result.set("正在解鎖本機金鑰…")
            self.submit("unlock", lambda app: app.unlock_device_keys(secret, origin=origin))

    def create(self):
        if self.create_button.instate(("disabled",)):
            return
        secret, name = self._input(creating=True), self.name.get()
        if secret is None:
            return
        if not messagebox.askokcancel("建立本機裝置金鑰", "確認首次建立此帳號的本機裝置金鑰？\n此步驟不會註冊或傳送訊息。", parent=self.window):
            return
        origin = self.context
        self.result.set("正在建立本機金鑰；完成後須另行初始化…")
        self.submit("create", lambda app: app.create_device_keys(name, secret, origin=origin))

    def lock(self):
        origin = self.context
        self._clear_input()
        self.submit("lock", lambda app: app.lock_device_keys(origin=origin))

    def reply(self, reply):
        if self.closed:
            return
        if reply.value is not None and (not isinstance(reply.value, DeviceKeyReply) or reply.value.dialog_id != self.dialog_id):
            return
        self.busy = False
        if reply.notice or reply.discarded:
            if reply.notice and reply.notice.login_required:
                self.parent.logout()
                return
            self.result.set(reply.notice.text if reply.notice else "操作已取消；建立結果需重新解鎖查核。")
        else:
            result = reply.value.result
            if not isinstance(result, AuthenticatedResult) or result.context != self.context:
                return
            self.view = result.value
            self.result.set(LABELS[self.view.status])
            self.local.set(f"本機裝置：{self.view.name or '尚未綁定'}\n裝置 ID：{self.view.device_id or '尚未註冊'}\n"
                           f"本地狀態：{self.view.local_status or '尚無註冊紀錄'}")
            self.parent.device_key_status.set(LABELS[self.view.status])
            self.parent.refresh_devices()
        self.parent.initialize_button.configure(state="normal")
        self.controls()

    def close(self, *, retain_unlock=False):
        if self.closed:
            return
        self.closed = True
        self._clear_input()
        self.worker.cancel_channels("device_keys_operation")
        if not retain_unlock:
            origin = self.context
            self.worker.submit("device_keys_cancel", lambda app: app.cancel_device_key_operation(origin))
        self.parent.initialize_button.configure(state="normal")
        self.window.destroy()
        if self.parent._device_keys_dialog is self:
            self.parent._device_keys_dialog = None
