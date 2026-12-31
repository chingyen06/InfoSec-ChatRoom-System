"""Explicit permanent decisions; closing an accepted operation cannot undo it."""

import tkinter as tk
import uuid
from dataclasses import dataclass, replace
from tkinter import messagebox, ttk

from client.application.auth import AuthenticatedResult


@dataclass(frozen=True, slots=True, repr=False)
class RevocationReply:
    dialog_id: str
    result: object


class RevocationDialog:
    def __init__(self, parent, target=None):
        self.parent, self.worker, self.target = parent, parent.worker, target
        self.context, self.dialog_id = parent.session.context, str(uuid.uuid4())
        self.closed, self.busy, self.operation, self.view = False, False, None, None
        self.window = tk.Toplevel(parent.root)
        self.window.title("永久撤銷" if target is None else "撤銷對方裝置信任")
        self.window.transient(parent.root)
        self.window.geometry("730x500")
        self.window.minsize(700, 470)
        frame = ttk.Frame(self.window, padding=18)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        self.binding = tk.StringVar(value=f"伺服器：{self.context.scope.server_url}\n正在載入本機紀錄…")
        ttk.Label(frame, textvariable=self.binding, wraplength=680).grid(row=0, column=0, sticky="w", pady=8)
        text = ("本機撤銷會永久停用此裝置金鑰、關閉連線及 Session，禁止舊 Outbox 重送。"
                "不會撤銷同帳號其他裝置，也不會刪除既有密文。" if target is None else
                "撤銷僅適用此本機裝置對指定 user／device 的信任；只關閉該裝置的 Session，禁止對該裝置傳送及重送。"
                "此操作不會向伺服器刪除對方裝置。")
        ttk.Label(frame, text=text + "\n確認後會保存禁止通訊；關閉視窗不會取消已接受的撤銷。", wraplength=680).grid(row=1, column=0, sticky="w", pady=8)
        self.secret = tk.StringVar()
        self.secret.trace_add("write", lambda *_: self.controls())
        secret_frame = ttk.Frame(frame)
        secret_frame.grid(row=2, column=0, sticky="ew", pady=6)
        secret_frame.columnconfigure(1, weight=1)
        ttk.Label(secret_frame, text="獨立解鎖密語（完成本機待辦時使用）").grid(row=0, column=0, padx=(0, 8))
        self.secret_entry = ttk.Entry(secret_frame, textvariable=self.secret, show="●")
        self.secret_entry.grid(row=0, column=1, sticky="ew")
        self.server = tk.BooleanVar(value=False)
        self.server_check = ttk.Checkbutton(frame, text="另向伺服器請求撤銷同一裝置（本機與伺服器結果分開呈現）", variable=self.server)
        self.server_check.grid(row=3, column=0, sticky="w", pady=6)
        self.confirmed = tk.BooleanVar(value=False)
        self.confirm_check = ttk.Checkbutton(frame, text="我已核對以下使用者／裝置 ID，了解此為永久決定", variable=self.confirmed, command=self.controls)
        self.confirm_check.grid(row=4, column=0, sticky="w", pady=8)
        self.result = tk.StringVar(value="正在讀取撤銷狀態…")
        ttk.Label(frame, textvariable=self.result, wraplength=680).grid(row=5, column=0, sticky="w", pady=10)
        actions = ttk.Frame(frame)
        actions.grid(row=6, column=0, sticky="ew", pady=10)
        self.revoke_button = ttk.Button(actions, text="確認撤銷／完成待辦", command=self.revoke)
        self.revoke_button.pack(side="left")
        self.refresh_button = ttk.Button(actions, text="重新查核", command=self.refresh)
        self.refresh_button.pack(side="left", padx=8)
        ttk.Button(actions, text="關閉", command=self.close).pack(side="right")
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()

    def controls(self):
        if not hasattr(self, "revoke_button"):
            return
        usable = not self.busy and self.view is not None and self.view.can_revoke
        supplied = not (self.view and self.view.requires_secret) or bool(self.secret.get())
        self.revoke_button.configure(state="normal" if usable and supplied and self.confirmed.get() else "disabled")
        self.refresh_button.configure(state="disabled" if self.busy else "normal")
        self.secret_entry.configure(state="normal" if usable and self.target is None and self.view.requires_secret else "disabled")
        self.server_check.configure(state="normal" if usable and self.target is None else "disabled")
        self.confirm_check.configure(state="normal" if usable else "disabled")

    def submit(self, action, call):
        if self.closed or self.busy:
            return
        self.busy, self.operation = True, action
        self.controls()
        dialog_id = self.dialog_id
        async def invoke(app):
            return RevocationReply(dialog_id, await call(app))
        self.worker.submit("revocation_operation", invoke, report_discard=True)

    def refresh(self):
        if self.busy:
            return
        self.secret.set("")
        self.confirmed.set(False)
        origin = self.context
        self.submit("view", lambda app: app.local_revocation_view(origin=origin) if self.target is None else
                    app.peer_revocation_view(*self.target, origin=origin))

    def revoke(self):
        if self.revoke_button.instate(("disabled",)):
            return
        value, origin = self.view, self.context
        secret = self.secret.get()
        self.secret.set("")
        if not messagebox.askokcancel("確認永久撤銷", f"伺服器：{origin.scope.server_url}\n使用者：{value.user_id}\n"
                f"裝置 ID：{value.device_id}\n確認停止並永久撤銷以上指定對象？已接受後不能以關閉視窗取消。", parent=self.window):
            return
        try:
            encoded = secret.encode("utf-8") if secret and self.target is None else None
            if encoded is not None and not 1 <= len(encoded) <= 1024:
                raise ValueError
        except (UnicodeError, ValueError):
            self.result.set("解鎖密語格式不正確或過長；撤銷尚未開始。")
            return
        self.confirmed.set(False)
        if self.target is None:
            self.parent._clear_chat()
        else:
            self.parent._prevent_peer_chat(*self.target)
        self.result.set("正在停止通訊並保存撤銷；結果不明時仍保持禁止，請重新查核。")
        if self.target is None:
            server = self.server.get()
            self.submit("revoke", lambda app: app.revoke_local_device(value.device_id, confirmed=True, server=server,
                secret=encoded, origin=origin))
        else:
            self.submit("revoke", lambda app: app.revoke_peer_trust(value.ticket, confirmed=True, origin=origin))

    def reply(self, reply):
        if self.closed or reply.value is not None and (not isinstance(reply.value, RevocationReply) or reply.value.dialog_id != self.dialog_id):
            return
        self.busy = False
        if reply.notice or reply.discarded:
            self.view = None
            self.secret.set("")
            self.confirmed.set(False)
            self.result.set(reply.notice.text if reply.notice else "結果未能顯示；已接受的撤銷仍有效，請重新查核。")
            if reply.notice and reply.notice.login_required:
                self.parent.logout()
                return
        else:
            result = reply.value.result
            if not isinstance(result, AuthenticatedResult) or (result.context.scope, result.context.login_id) != (self.context.scope, self.context.login_id):
                return
            if self.parent.session is None or (self.parent.session.context.scope, self.parent.session.context.login_id) != (result.context.scope, result.context.login_id):
                return
            self.context = result.context
            self.parent.session = replace(self.parent.session, context=result.context)
            self.view = result.value
            self.confirmed.set(False)
            value = self.view
            self.binding.set(f"伺服器：{self.context.scope.server_url}\n使用者 ID：{value.user_id}\n裝置 ID：{value.device_id or '尚未建立'}")
            if value.kind == "local":
                server = {"not_requested": "未請求", "unknown": "結果不明／待確認", "confirmed": "伺服器回報已撤銷"}[value.server]
                self.result.set(f"禁止通訊紀錄：{'已保存' if value.accepted else '尚未接受'}\n"
                    f"金鑰端：{'已永久撤銷' if value.keys else '尚未完成'}；本地停用：{'完成' if value.metadata else '尚未完成'}\n"
                    f"伺服器端：{server}")
                if value.accepted:
                    self.parent.device_status.set("本機金鑰已永久撤銷。" if value.keys else "本機已禁止通訊；金鑰端撤銷待完成。")
                    self.parent.initialize_button.configure(state="disabled")
            else:
                self.result.set(f"禁止通訊紀錄：{'已保存' if value.accepted else '尚未接受'}\n"
                    f"信任儲存：{'已永久撤銷' if value.trust else '尚未完成'}；版本：{value.revision or '需重新查核'}")
            if self.operation == "revoke":
                if self.target is None:
                    self.parent._clear_chat()
                else:
                    self.parent._prevent_peer_chat(*self.target)
                self.parent.refresh_devices()
                self.parent.refresh_trust_states()
        self.controls()

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.secret.set("")
        self.confirmed.set(False)
        self.worker.cancel_channels("revocation_operation")
        if self.busy and self.operation == "revoke":
            self.parent.status.set("撤銷畫面已關閉；已接受的決定仍會保存，請重新查核結果。")
        self.window.destroy()
        if self.parent._revocation_dialog is self:
            self.parent._revocation_dialog = None
