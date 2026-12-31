"""One explicit out-of-band review. Only public codes and counts reach Tk."""

import tkinter as tk
from tkinter import messagebox, ttk
from uuid import uuid4

from client.application.desktop_transfer import TransferReply
from client.ui.transfer_review import confirm_transfer, omitted_text


class TransferWindow:
    def __init__(self, dialog):
        self.owner = dialog
        self.identifier = str(uuid4())
        self.channel = "recovery_transfer_" + self.identifier
        self.backup = dialog.filename.get()
        self.window = tk.Toplevel(dialog.window)
        self.window.transient(dialog.window)
        self.window.title("跨裝置恢復")
        frame = ttk.Frame(self.window, padding=16)
        frame.pack(fill="both", expand=True)
        ttk.Label(frame, text=f"備份  {self.backup}").pack(anchor="w")
        ttk.Label(frame, text="兩端需使用同一帳號、HTTPS 安全連線，並已核對裝置信任。\n"
                  "透過可信管道交換下方代碼。請勿貼入密碼、解鎖密語或任何私鑰。").pack(anchor="w", pady=6)
        self.hint = tk.StringVar()
        ttk.Label(frame, textvariable=self.hint, wraplength=540).pack(anchor="w")
        self.input = tk.Text(frame, width=64, height=4, wrap="char")
        self.input.pack(fill="x", pady=6)
        self.actions = ttk.Frame(frame)
        self.actions.pack(fill="x")
        ttk.Label(frame, text="給另一台裝置的代碼（全選後複製）").pack(anchor="w", pady=(12, 0))
        self.output = tk.Text(frame, width=64, height=4, wrap="char", state="disabled")
        self.output.pack(fill="x")
        self.cancel = ttk.Button(frame, text="取消移轉", command=self.close)
        self.cancel.pack(anchor="e", pady=(12, 0))
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.stage = "new"
        self.busy = False
        self.options("來源裝置先輸入新裝置 ID 指定對象。新裝置請貼入來源提供的授權碼。",
                     ("來源指定新裝置", "enroll"), ("新裝置提出請求", "request"))

    def options(self, text, *buttons):
        self.hint.set(text)
        for child in self.actions.winfo_children():
            child.destroy()
        for label, action in buttons:
            ttk.Button(self.actions, text=label, command=lambda step=action: self.submit(step)).pack(side="left")

    def submit(self, action, **inputs):
        if self.busy:
            return
        data = self.input.get("1.0", "end-1c").strip()
        if action in ("request", "enroll"):
            role = "來源" if action == "request" else "接收"
            if not messagebox.askyesno("指定移轉裝置", f"確認已獨立核對本次{role}裝置？\n{data[:36]}",
                                       parent=self.window, default=messagebox.NO):
                return
            inputs.update(peer=data, backup=self.backup, confirmed=True)
        elif action == "offer":
            inputs.update(code=data, backup=self.backup)
        elif action == "review":
            inputs.update(code=data)
        elif action == "restore":
            if not messagebox.askyesno("確認恢復", "匯入已預覽的歷史訊息？", parent=self.window, default=messagebox.NO):
                return
            inputs.update(confirmed=True)
        self.input.delete("1.0", "end")
        self.busy = True
        self.options("正在處理…")
        origin, dialog = self.owner.context, self.identifier
        self.owner.worker.submit(self.channel, lambda app: app.transfer(action, origin=origin, dialog=dialog, **inputs),
                                 report_discard=True)

    def reply(self, reply):
        if reply.channel != self.channel:
            return
        self.busy = False
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")
        if reply.discarded or reply.notice or reply.value.context != self.owner.context:
            self.options("移轉未完成。請檢查連線、信任、代碼及歷史副本解鎖狀態。取消未確認時，請在另一端取消。")
            self.stage = "failed"
            self.cancel.configure(text="關閉")
            return
        result = reply.value.value
        if type(result) is not TransferReply:
            return
        self.stage = result.stage
        if result.code:
            self.output.configure(state="normal")
            self.output.insert("1.0", result.code)
            self.output.configure(state="disabled")
        if self.stage == "confirm":
            if confirm_transfer(self.window, result.review):
                self.submit("confirm", review=result.review, confirmed=True)
            else:
                self.submit("cancel")
        elif self.stage == "offer":
            self.options("將下方授權碼交給指定的新裝置，收到請求碼後貼在此處。", ("來源裝置建立挑戰", "offer"))
        elif self.stage in ("challenge", "proof"):
            hint = ("傳送下方請求碼，收到挑戰碼後貼在此處。" if self.stage == "challenge" else
                    "傳送下方挑戰碼，收到持有證明碼後貼在此處。" + omitted_text(result.omitted))
            self.options(hint, ("核對指紋", "review"))
        elif self.stage == "receive":
            self.options("傳送下方持有證明碼。等待來源確認上傳後再下載。", ("下載及預覽", "receive"))
        elif self.stage == "sent":
            self.options("已上傳。請等待新裝置完成還原。現在取消會撤回尚未使用的授權。", ("完成並關閉", "finish"))
        elif self.stage == "restore":
            self.options(f"可新增 {result.count} 筆密文信封，尚未匯入；這不是可讀訊息數。\n"
                         "歷史副本仍需可用金鑰且未超過原始 30 天保存期限；可讀／過期筆數未確認。"
                         + omitted_text(result.omitted), ("確認匯入", "restore"))
        else:
            self.options(f"已匯入 {result.count} 筆密文信封；這不是可讀訊息數。\n"
                         "過期副本無法還原明文，保存期限不會延長；可讀／過期筆數未確認。"
                         + omitted_text(result.omitted) if self.stage == "done" else
                         "已取消移轉。" if self.stage == "cancelled" else "來源流程已結束。")
            self.cancel.configure(text="關閉")
            if self.stage == "done":
                self.owner.parent.refresh_conversations()
                self.owner.parent.refresh_history()

    def close(self, *, force=False):
        if not force and self.stage not in ("new", "done", "failed", "cancelled", "finished"):
            if not self.busy:
                self.submit("cancel")
            return
        if self.busy and not force:
            return
        if force and self.stage not in ("done", "cancelled", "finished"):
            origin, dialog = self.owner.context, self.identifier
            self.owner.worker.submit("transfer_cleanup_" + dialog,
                                     lambda app: app.transfer("cancel", origin=origin, dialog=dialog))
        self.window.destroy()
        self.owner.transfer = None
