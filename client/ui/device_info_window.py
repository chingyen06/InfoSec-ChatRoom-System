"""Public device identifiers, with no key-management or network operations."""

import tkinter as tk
from tkinter import ttk


class DeviceInfoDialog:
    def __init__(self, parent, candidate, *, own):
        self.parent, self.closed = parent, False
        self.window = tk.Toplevel(parent.root)
        self.window.title("裝置資訊（僅檢視）")
        self.window.transient(parent.root)
        self.window.geometry("720x270")
        self.window.minsize(660, 250)
        frame = ttk.Frame(self.window, padding=16)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(1, weight=1)
        self.local_id = tk.StringVar(value=parent.session.context.device_id or "尚未初始化")
        self.selected_id = tk.StringVar(value=candidate.device_id)
        ttk.Label(frame, text=f"{'我的裝置' if own else '對方裝置'}：{candidate.name}", wraplength=640).grid(
            row=0, column=0, columnspan=2, sticky="w", pady=(0, 12))
        self.entries = []
        for row, (label, variable) in enumerate((("目前本機裝置 ID", self.local_id),
                                                ("清單選取的裝置 ID", self.selected_id)), 1):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", padx=(0, 12), pady=5)
            entry = ttk.Entry(frame, textvariable=variable, state="readonly", font="TkFixedFont", width=36)
            entry.grid(row=row, column=1, sticky="ew", pady=5)
            self.entries.append(entry)
        hint = ("此列就是目前本機裝置。" if candidate.device_id == parent.session.context.device_id else
                "此列是帳號下的其他裝置。" if own else "請將選取的裝置 ID 與對方的目前本機裝置 ID 比對。")
        ttk.Label(frame, text=hint + "\n點欄位後 Ctrl+A、Ctrl+C 可複製完整 ID；已註冊不代表在線。",
                  wraplength=640).grid(row=3, column=0, columnspan=2, sticky="w", pady=12)
        self.close_button = ttk.Button(frame, text="關閉", command=self.close)
        self.close_button.grid(row=4, column=1, sticky="e")
        self.window.protocol("WM_DELETE_WINDOW", self.close)
        self.window.bind("<Escape>", lambda event: self.close())

    def close(self):
        if not self.closed:
            self.closed = True
            self.window.destroy()
            if self.parent._device_info_dialog is self:
                self.parent._device_info_dialog = None
