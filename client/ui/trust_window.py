"""Show public fingerprints; independent expected evidence always starts empty."""

import tkinter as tk
import uuid
from dataclasses import dataclass
from tkinter import messagebox, ttk

from client.application.auth import AuthenticatedResult
from client.application.trust import NEEDS_NAME, TrustInspection, TrustStatus
from client.device.trust import Fingerprints

STATE_LABELS = {
    "local": "本機身分", "trusted": "已手動信任", "unverified": "尚未信任", "key_changed": "公鑰已變更",
    "blocked": "已封鎖", "revoked": "已撤銷信任", "locked": "尚未解鎖／初始化",
    "first_use": "信任尚未設定", "unavailable": "信任無法使用", "not_configured": "待驗證",
    "revocation_pending": "信任撤銷待完成", NEEDS_NAME: "需重新確認（公鑰未變更）",
}
STORE_LABELS = {
    TrustStatus.NOT_CONFIGURED: "正式信任管理尚未設定。",
    TrustStatus.LOCKED: "請先解鎖金鑰並初始化本機裝置。",
    TrustStatus.FIRST_USE: "信任資料尚未就緒；首次設定需明確建立，不會覆寫既有資料。",
    TrustStatus.READY: "已載入此本機裝置的信任資料。",
    TrustStatus.UNAVAILABLE: "既有信任資料遺失、無法解鎖或毀損；已停止連線，不會重建。",
}


@dataclass(frozen=True, slots=True, repr=False)
class TrustReply:
    dialog_id: str
    result: object


class TrustDialog:
    def __init__(self, parent, target=None):
        self.parent, self.worker, self.target = parent, parent.worker, target
        self.context, self.dialog_id = parent.session.context, str(uuid.uuid4())
        self.closed, self.busy, self.operation = False, False, None
        self.view, self.inspection = None, None
        self.window = tk.Toplevel(parent.root)
        self.window.title("裝置指紋與手動信任")
        self.window.transient(parent.root)
        self.window.geometry("790x710")
        self.window.minsize(760, 690)
        frame = ttk.Frame(self.window, padding=16)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)
        self.binding = tk.StringVar(value=f"伺服器：{self.context.scope.server_url}\n本機使用者：{parent.session.username} "
            f"({self.context.scope.account_id})\n本機裝置 ID：{self.context.device_id or '尚未初始化'}")
        ttk.Label(frame, textvariable=self.binding, wraplength=740).grid(row=0, column=0, columnspan=2, sticky="w")
        self.local, self.peer = tk.StringVar(), tk.StringVar(value="選取對方裝置可查看候選指紋。")
        peer_widgets = []
        for row, (title, variable) in enumerate((("本機公鑰指紋", self.local), ("選定裝置候選指紋", self.peer)), 1):
            label = ttk.Label(frame, text=title)
            label.grid(row=row * 2 - 1, column=0, columnspan=2, sticky="w", pady=(10, 2))
            # Separate fields preserve complete 64-character fingerprints for copying.
            text = tk.Text(frame, height=4 if row == 2 else 2, wrap="none", font=("TkFixedFont", 9))
            text.grid(row=row * 2, column=0, columnspan=2, sticky="ew")
            def update(*_, widget=text, value=variable):
                widget.configure(state="normal")
                widget.delete("1.0", "end")
                widget.insert("1.0", value.get())
                widget.configure(state="disabled")
            variable.trace_add("write", update)
            update()
            if row == 2:
                peer_widgets.extend((label, text))
        self.guidance = ("請透過獨立可信管道取得並核對以下兩個指紋；伺服器候選值不會自動作為核准證據。" if target else
                         "這是本機指紋，供另一端核對。要核准對方：關閉此視窗，至「對方裝置」查找並選取裝置，"
                         "按「加入本地會話」，再開啟聊天區的「指紋／信任…」。")
        ttk.Label(frame, text=self.guidance,
                  wraplength=740).grid(row=5, column=0, columnspan=2, sticky="w", pady=10)
        self.expected_x, self.expected_e = tk.StringVar(), tk.StringVar()
        self.entries = []
        for row, (label, variable) in enumerate((("預期 X25519", self.expected_x), ("預期 Ed25519", self.expected_e)), 6):
            field_label = ttk.Label(frame, text=label)
            field_label.grid(row=row, column=0, sticky="w", padx=(0, 8), pady=4)
            entry = ttk.Entry(frame, textvariable=variable)
            entry.grid(row=row, column=1, sticky="ew")
            self.entries.append(entry)
            peer_widgets.extend((field_label, entry))
            variable.trace_add("write", lambda *_: self.controls())
        self.confirmed = tk.BooleanVar(value=False)
        self.check = ttk.Checkbutton(frame, text="我已透過獨立管道核對此使用者、裝置及兩個指紋", variable=self.confirmed,
                                     command=self.controls)
        self.check.grid(row=8, column=0, columnspan=2, sticky="w", pady=8)
        self.result = tk.StringVar(value="正在檢查信任資料…")
        ttk.Label(frame, textvariable=self.result, wraplength=740).grid(row=9, column=0, columnspan=2, sticky="w", pady=8)
        actions = ttk.Frame(frame)
        actions.grid(row=10, column=0, columnspan=2, sticky="ew", pady=8)
        self.initialize_button = ttk.Button(actions, text="首次建立信任資料", command=self.initialize)
        self.refresh_button = ttk.Button(actions, text="重新查核", command=self.refresh)
        self.approve_button = ttk.Button(actions, text="核准此裝置", command=self.approve)
        for button in (self.initialize_button, self.refresh_button, self.approve_button):
            button.pack(side="left", padx=(0, 8))
        ttk.Button(actions, text="關閉", command=self.close).pack(side="right")
        revocations = ttk.Frame(frame)
        revocations.grid(row=11, column=0, columnspan=2, sticky="ew", pady=4)
        self.local_revoke_button = ttk.Button(revocations, text="撤銷本機裝置…", command=parent.open_local_revocation)
        self.local_revoke_button.pack(side="left")
        self.peer_binding = None
        if target:
            if target[0] == parent.session.username:
                self.peer_binding = (self.context.scope.account_id, target[1])
            elif parent.peer_result and parent.peer_result.value.user and parent.peer_result.value.user.username == target[0]:
                self.peer_binding = (parent.peer_result.value.user.id, target[1])
        self.peer_revoke_button = ttk.Button(revocations, text="撤銷選定裝置信任…",
            command=lambda: parent.open_peer_revocation(self.peer_binding))
        self.peer_revoke_button.pack(side="left", padx=8)
        if target is None:
            self.window.title("本機裝置指紋")
            self.window.geometry("790x440")
            self.window.minsize(760, 420)
            for widget in (*peer_widgets, self.check):
                widget.grid_remove()
            self.approve_button.pack_forget()
            self.peer_revoke_button.pack_forget()
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()

    def clear_input(self):
        self.expected_x.set("")
        self.expected_e.set("")
        self.confirmed.set(False)

    def controls(self):
        if not hasattr(self, "approve_button"):
            return
        self.local_revoke_button.configure(state="normal" if not self.busy and self.parent.session.trust_required else "disabled")
        self.peer_revoke_button.configure(state="normal" if not self.busy and self.peer_binding is not None
            and self.parent.session.trust_required else "disabled")
        evidence = all(len(value.get().strip()) == 64 and all(c in "0123456789abcdefABCDEF" for c in value.get().strip())
                       for value in (self.expected_x, self.expected_e))
        allowed = not self.busy and self.inspection is not None and self.inspection.ticket is not None
        self.approve_button.configure(state="normal" if allowed and evidence and self.confirmed.get() else "disabled")
        self.initialize_button.configure(state="normal" if not self.busy and self.view is not None
            and self.view.status is TrustStatus.FIRST_USE else "disabled")
        self.refresh_button.configure(state="disabled" if self.busy else "normal")
        for entry in (*self.entries, self.check):
            entry.configure(state="normal" if allowed else "disabled")

    def submit(self, operation, call):
        if self.closed or self.busy:
            return
        self.busy, self.operation = True, operation
        self.controls()
        dialog_id = self.dialog_id
        async def invoke(app):
            return TrustReply(dialog_id, await call(app))
        self.worker.submit("trust_operation", invoke, report_discard=True)

    def refresh(self):
        if self.busy:
            return
        if self.inspection and self.inspection.ticket:
            ticket = self.inspection.ticket
            self.worker.submit("trust_cancel", lambda app: app.cancel_trust_inspection(ticket))
        self.inspection = None
        self.clear_input()
        if self.target:
            self.peer.set("正在重新查核所選裝置…")
        origin = self.context
        self.submit("view", lambda app: app.trust_view(origin=origin))

    def initialize(self):
        if self.initialize_button.instate(("disabled",)):
            return
        if not messagebox.askokcancel("首次建立信任資料", "確認為以下本機裝置首次建立信任資料？\n"
                f"{self.context.scope.server_url}\n{self.context.device_id}\n既有資料不會覆寫；遺失或毀損時請勿重設。", parent=self.window):
            return
        self.parent._clear_chat()
        origin = self.context
        self.submit("initialize", lambda app: app.initialize_trust(origin=origin))

    def approve(self):
        if self.approve_button.instate(("disabled",)):
            return
        ticket, origin = self.inspection.ticket, self.context
        expected = Fingerprints(self.expected_x.get().strip().lower(), self.expected_e.get().strip().lower())
        self.clear_input()
        self.inspection = None
        self.parent._clear_chat()
        self.result.set("正在重新查核所選裝置並核准；完成後需重新啟動連線。")
        self.submit("approve", lambda app: app.approve_device_trust(ticket, expected, confirmed=True, origin=origin))

    def reply(self, reply):
        if self.closed or reply.value is not None and (not isinstance(reply.value, TrustReply) or reply.value.dialog_id != self.dialog_id):
            return
        self.busy = False
        if reply.notice or reply.discarded:
            self.inspection = None
            self.clear_input()
            self.peer.set("查核未完成；先前候選值不再用於核准，請重新查詢。")
            if self.operation in ("initialize", "approve"):
                self.view = None
            if reply.notice and reply.notice.login_required:
                self.parent.logout()
                return
            self.result.set(reply.notice.text if reply.notice else "操作已取消；若已送出核准，請重新查核結果。")
        else:
            result = reply.value.result
            if not isinstance(result, AuthenticatedResult) or result.context != self.context:
                return
            value = result.value
            self.view = value.view if isinstance(value, TrustInspection) else value
            if self.view.status is TrustStatus.UNAVAILABLE:
                self.parent._clear_chat()
            if self.view.local_fingerprints:
                fp = self.view.local_fingerprints
                self.local.set(f"X25519:  {fp.x25519}\nEd25519: {fp.ed25519}")
            else:
                self.local.set("")
            self.result.set(STORE_LABELS[self.view.status])
            if isinstance(value, TrustInspection):
                self.inspection = value
                row, fp = value.row, value.fingerprints
                self.peer.set(f"{value.username} ({row.candidate.user_id}) / {row.candidate.device_id}\n"
                    f"伺服器：{row.candidate.availability.value}；本機：{STATE_LABELS[row.state]}；版本：{row.revision}\n"
                    f"X25519:  {fp.x25519}\nEd25519: {fp.ed25519}")
                if value.stopped:
                    self.parent._clear_chat()
                if self.view.status is TrustStatus.READY:
                    reason = "先前的核准沒有記錄對方帳號名稱，請重新核對指紋後核准。" if row.state == NEEDS_NAME else ""
                    self.result.set(f"{STATE_LABELS[row.state]}。{reason}核准只適用此本機裝置及選定對方裝置；需重新連線協商。")
                self.parent.refresh_trust_states()
            elif self.target and self.view.status in (TrustStatus.FIRST_USE, TrustStatus.READY, TrustStatus.UNAVAILABLE):
                username, device_id = self.target
                origin = self.context
                self.submit("inspect", lambda app: app.inspect_device_trust(username, device_id, origin=origin))
                return
        self.controls()

    def close(self):
        if self.closed:
            return
        self.closed = True
        self.clear_input()
        self.worker.cancel_channels("trust_operation")
        if self.inspection and self.inspection.ticket:
            ticket = self.inspection.ticket
            self.worker.submit("trust_cancel", lambda app: app.cancel_trust_inspection(ticket))
        if self.busy and self.operation == "approve":
            self.parent.status.set("核准畫面已關閉；已送出的決定可能完成，請重新查核。")
        self.window.destroy()
        if self.parent._trust_dialog is self:
            self.parent._trust_dialog = None
