"""Backup/recovery dialog. Tk sees counts and fixed notices, never key material."""

import tkinter as tk
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from tkinter import ttk

from client.application.auth import AuthenticatedResult
from client.application.backups import BackupStatus
from client.ui.transfer_review import omitted_text


LABELS = {
    BackupStatus.READY: "同裝置備份／恢復已就緒。",
    BackupStatus.NOT_CONFIGURED: "備份專用金鑰提供者尚未設定，功能未就緒。",
    BackupStatus.DEVICE_REQUIRED: "請先初始化本機裝置，再重新檢查。",
    BackupStatus.REVOKED: "本機裝置已撤銷，無法執行備份／恢復。",
    BackupStatus.PROVIDER_FAILED: "安全金鑰提供者無法完成操作，請重新檢查。",
    BackupStatus.PREVIEW_REQUIRED: "請先檢查恢復，再確認同裝置恢復。",
    BackupStatus.PREVIEW_CHANGED: "備份檔案已變更，請重新檢查恢復。",
    BackupStatus.ALREADY_EXISTS: "備份檔名已存在，請改用新檔名。",
    BackupStatus.CONFLICT: "發現內容衝突，未匯入訊息。",
    BackupStatus.KEY_UNAVAILABLE: "請檢查備份金鑰。含歷史副本的備份需先解鎖副本。",
    BackupStatus.INTEGRITY_FAILED: "備份驗證失敗，請確認金鑰與檔案完整性。",
    BackupStatus.INVALID_BACKUP: "備份格式或檔名無效；檔名須為單一小寫檔名。",
    BackupStatus.SCOPE_MISMATCH: "備份來源 server／帳號不符，未匯入訊息。",
    BackupStatus.STORAGE_FAILED: "無法讀寫備份或本地資料，請確認檔案可用。",
    BackupStatus.LIMIT_EXCEEDED: "備份超過支援的大小或訊息筆數限制。",
    BackupStatus.FAILED: "備份／恢復失敗，請重新檢查。",
}

FIELD_LABELS = {"id": "訊息 ID", "type": "訊息類型", "version": "版本", "session_id": "會話識別碼",
    "sender_id": "傳送者", "recipient_id": "收件者", "sender_device_id": "傳送裝置", "recipient_device_id": "收件裝置",
    "sequence": "序號", "signature": "簽章", "nonce": "加密參數", "ciphertext": "密文", "created_at": "建立時間",
    "extensions": "額外欄位", "other": "其他欄位"}


@dataclass(frozen=True, slots=True, repr=False)
class RecoveryUiReply:
    dialog_id: str
    operation: str
    backup_ref: str | None
    result: object


class RecoveryDialog:
    def __init__(self, parent):
        self.parent, self.worker = parent, parent.worker
        self.context = parent.session.context
        self.dialog_id = str(uuid.uuid4())
        self.closed, self.busy, self.ready = False, False, False
        self.operation, self.preview_id = None, None
        self.window = tk.Toplevel(parent.root)
        self.window.title("備份與恢復")
        self.window.transient(parent.root)
        self.window.geometry("700x490")
        self.window.minsize(620, 460)
        self.window.columnconfigure(0, weight=1)
        self.window.rowconfigure(0, weight=1)
        frame = ttk.Frame(self.window, padding=16)
        frame.grid(row=0, column=0, sticky="nsew")
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(6, weight=1)
        ttk.Label(frame, text="備份本機信封及已解鎖的加密副本。恢復不會補回金鑰或自動重送。",
                  wraplength=650).grid(row=0, column=0, sticky="w")
        ttk.Label(frame, text="檔案保存在此客戶端資料區，依 server／帳號分開。", style="Muted.TLabel").grid(row=1, column=0, sticky="w", pady=(3, 12))
        ttk.Label(frame, text="備份檔名（小寫英數、. _ -，不含路徑）").grid(row=2, column=0, sticky="w")
        name = "backup-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-") + uuid.uuid4().hex[:8] + ".enc"
        self.filename = tk.StringVar(value=name)
        self.entry = ttk.Combobox(frame, textvariable=self.filename)
        self.entry.grid(row=3, column=0, sticky="ew", pady=(4, 10))
        actions = ttk.Frame(frame)
        actions.grid(row=4, column=0, sticky="ew")
        self.backup_button = ttk.Button(actions, text="建立加密備份", command=self.create_backup)
        self.preview_button = ttk.Button(actions, text="檢查恢復（dry-run）", command=self.preview_restore)
        self.restore_button = ttk.Button(actions, text="確認同裝置恢復", command=self.restore)
        for column, button in enumerate((self.backup_button, self.preview_button, self.restore_button)):
            button.grid(row=0, column=column, padx=(0, 6), sticky="ew")
            actions.columnconfigure(column, weight=1)
        self.result = tk.StringVar(value="正在檢查備份設定…")
        ttk.Label(frame, textvariable=self.result, wraplength=580).grid(row=5, column=0, sticky="w", pady=10)
        tree_frame, self.conflicts = parent._tree(frame, ("訊息 ID", "衝突欄位"), (300, 300))
        self.conflicts.configure(height=4)
        tree_frame.grid(row=6, column=0, sticky="nsew")
        footer = ttk.Frame(frame)
        footer.grid(row=7, column=0, sticky="ew", pady=(10, 0))
        self.refresh_button = ttk.Button(footer, text="重新檢查設定", command=self.refresh)
        self.refresh_button.pack(side="left")
        self.transfer = None
        self.transfer_button = ttk.Button(footer, text="跨裝置恢復", command=self.open_transfer)
        self.transfer_button.pack(side="left", padx=6)
        ttk.Button(footer, text="關閉", command=self.close).pack(side="right")
        ttk.Label(frame, text="清單最多顯示 100 筆，亦可輸入檔名；跨裝置恢復需連線並核對雙方指紋。", style="Muted.TLabel").grid(row=8, column=0, sticky="w", pady=(6, 0))
        self._trace = self.filename.trace_add("write", self._edited)
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.refresh()

    def open_transfer(self):
        from client.ui.desktop_transfer import TransferWindow
        if self.transfer is None:
            self.transfer = TransferWindow(self)
        else:
            self.transfer.window.lift()

    def controls(self):
        self.transfer_button.configure(state="disabled" if self.busy else "normal")
        enabled = self.ready and not self.busy and self.parent.session is not None and self.parent.session.context == self.context
        self.backup_button.configure(state="normal" if enabled else "disabled")
        self.preview_button.configure(state="normal" if enabled else "disabled")
        self.restore_button.configure(state="normal" if enabled and self.preview_id is not None else "disabled")
        self.refresh_button.configure(state="disabled" if self.busy else "normal")

    def _edited(self, *args):
        self.preview_id = None
        self.conflicts.delete(*self.conflicts.get_children())
        if self.busy and self.operation != "view":
            self.worker.cancel_channels("recovery_")
            self.busy = False
            self.result.set("檔名已變更，請重新檢查恢復。")
        self.controls()

    def submit(self, operation, call, backup_ref=None):
        if self.closed or self.busy:
            return
        self.busy, self.operation, self.preview_id = True, operation, None
        self.conflicts.delete(*self.conflicts.get_children())
        self.controls()
        dialog_id = self.dialog_id
        async def invoke(app):
            return RecoveryUiReply(dialog_id, operation, backup_ref, await call(app))
        self.worker.submit("recovery_operation", invoke, report_discard=True)

    def refresh(self):
        self.result.set("正在檢查備份設定…")
        origin = self.context
        self.submit("view", lambda app: app.backup_view(origin=origin))

    def create_backup(self):
        if self.backup_button.instate(("disabled",)):
            return
        ref = self.filename.get()
        origin = self.context
        self.result.set("正在建立加密備份…")
        self.submit("create", lambda app: app.create_backup(ref, origin=origin), ref)

    def preview_restore(self):
        if self.preview_button.instate(("disabled",)):
            return
        ref = self.filename.get()
        origin = self.context
        self.result.set("正在驗證備份並檢查恢復；尚未匯入訊息…")
        self.submit("preview", lambda app: app.preview_restore(ref, origin=origin), ref)

    def restore(self):
        if self.restore_button.instate(("disabled",)):
            return
        ref, token = self.filename.get(), self.preview_id
        origin = self.context
        self.result.set("正在執行同裝置恢復…")
        self.submit("restore", lambda app: app.restore_backup(ref, token, origin=origin), ref)

    def reply(self, reply):
        if reply.channel.startswith("recovery_transfer_"):
            if not self.closed and self.transfer is not None:
                self.transfer.reply(reply)
            return
        if self.closed:
            return
        if not reply.discarded and not reply.notice:
            tagged = reply.value
            if (type(tagged) is not RecoveryUiReply or tagged.dialog_id != self.dialog_id
                    or not isinstance(tagged.result, AuthenticatedResult) or tagged.result.context != self.context
                    or self.parent.session is None or self.parent.session.context != self.context):
                return
        self.busy = False
        if reply.discarded:
            self.preview_id = None
            self.result.set("操作已取消，請重新檢查。")
            self.controls()
            return
        if reply.notice:
            self.preview_id = None
            if reply.notice.login_required:
                self.parent.logout()
            else:
                self.result.set(reply.notice.text)
                self.controls()
            return
        tagged = reply.value
        if tagged.operation != "view" and tagged.backup_ref != self.filename.get():
            self.controls()
            return
        value = tagged.result.value
        if tagged.operation == "view":
            self.ready = value.status == BackupStatus.READY
            self.entry.configure(values=value.backups)
        if value.status == BackupStatus.BACKED_UP:
            names = tuple(self.entry.cget("values"))
            self.entry.configure(values=tuple(dict.fromkeys((value.backup_ref, *names)))[:100])
            self.result.set(f"加密備份已建立：{value.backup_ref}\n共 {value.total} 筆密文信封，{value.bytes_written} bytes。"
                            + omitted_text(value.copies_omitted)
                            + (f"\n超過備份上限，{value.unverified_omitted} 筆未驗證的訊息未放入備份。"
                               if value.unverified_omitted else ""))
        elif value.status == BackupStatus.PREVIEW_READY:
            self.preview_id = value.preview_id
            self.result.set(f"檢查通過，尚未匯入：可新增 {value.inserted} 筆密文信封，重複 {value.skipped} 筆。\n"
                            "確認後不會自動傳送；信封筆數不代表可讀訊息數。\n"
                            "歷史副本仍需可用金鑰且未超過原始 30 天保存期限；可讀／過期筆數未確認。"
                            + omitted_text(value.copies_omitted))
        elif value.status == BackupStatus.RESTORED:
            self.result.set(f"同裝置恢復完成：新增 {value.inserted} 筆密文信封，略過重複 {value.skipped} 筆信封。\n"
                            "聊天內容仍需可用的歷史金鑰；過期副本無法還原明文，保存期限不會延長。\n"
                            "以上不是可讀訊息或過期副本的統計。"
                            + omitted_text(value.copies_omitted))
            self.parent.refresh_conversations()
            self.parent.refresh_history()
        else:
            self.preview_id = None
            self.result.set(LABELS.get(value.status, LABELS[BackupStatus.FAILED]))
        if value.status == BackupStatus.CONFLICT:
            self.result.set(f"發現 {value.conflict_count} 筆內容衝突，未匯入訊息。\n下方最多顯示 25 筆。")
            for conflict in value.conflicts:
                self.conflicts.insert("", "end", values=(conflict.message_id or "無法顯示",
                    "、".join(FIELD_LABELS.get(field, "其他欄位") for field in conflict.fields)))
        if value.status in (BackupStatus.NOT_CONFIGURED, BackupStatus.DEVICE_REQUIRED, BackupStatus.REVOKED, BackupStatus.PROVIDER_FAILED):
            self.ready = False
        self.controls()

    def close(self):
        if self.closed:
            return
        self.closed = True
        if self.transfer is not None:
            self.transfer.close(force=True)
        self.worker.cancel_channels("recovery_")
        self.preview_id = None
        self.filename.trace_remove("write", self._trace)
        self.result.set("")
        self.conflicts.delete(*self.conflicts.get_children())
        self.window.destroy()
        self.parent._recovery_dialog = None
