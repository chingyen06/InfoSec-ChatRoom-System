"""Tk views. Application DTOs arrive through a polled queue, never Tk callbacks from workers."""

import tkinter as tk
from dataclasses import replace
from tkinter import font as tkfont
from tkinter import messagebox
from tkinter import ttk

from client.application.auth import AuthenticatedResult
from client.application.backups import BackupStatus
from client.application.browser import SessionView
from client.application.device_initialization import DeviceInitStatus
from client.application.device_keys import DeviceKeyStatus
from client.application.directory import DeviceAvailability, PeerStatus
from client.ui.chat_window import ChatWindowMixin
from client.ui.archive_window import ArchiveControls
from client.ui.clipboard import DesktopClipboard
from client.ui.recovery_window import RecoveryDialog
from client.ui.device_keys_window import DeviceKeysDialog, LABELS as DEVICE_KEY_LABELS
from client.ui.device_info_window import DeviceInfoDialog
from client.ui.trust_window import TrustDialog, STATE_LABELS
from client.ui.revocation_window import RevocationDialog


class BrowserWindow(ChatWindowMixin):
    def __init__(self, root, worker, server_url, *, demo=False):
        self.root, self.worker = root, worker
        self.session = None
        self.peer_result = None
        self.selected_peer = None
        self.next_cursor = None
        self.history_rows = {}
        self._search_username = None
        self._closed = False
        self._demo = demo
        self._recovery_dialog = None
        self._device_keys_dialog = None
        self._device_info_dialog = None
        self._trust_dialog = None
        self._revocation_dialog = None
        self._own_candidates = ()
        self._peer_trust_states = {}
        self._init_chat()
        root.title("InfoSec Chat")
        root.geometry("1100x780")
        root.minsize(920, 680)
        style = ttk.Style(root)
        style.theme_use("clam")
        families = set(tkfont.families(root))
        family = next((name for name in ("Noto Sans CJK TC", "Microsoft JhengHei UI") if name in families),
                      tkfont.nametofont("TkDefaultFont", root=root).actual("family"))
        style.configure(".", font=(family, 10))
        style.configure("Title.TLabel", font=(family, 18, "bold"))
        style.configure("Section.TLabel", font=(family, 12, "bold"))
        style.configure("Muted.TLabel", foreground="#586579")
        style.configure("Warning.TLabel", foreground="#895900")
        style.configure("Treeview", rowheight=25)
        style.configure("TButton", padding=(10, 6))
        root.columnconfigure(0, weight=1)
        root.rowconfigure(1, weight=1)
        header = ttk.Frame(root, padding=(24, 2))
        header.grid(row=0, column=0, sticky="ew")
        header.columnconfigure(0, weight=1)
        ttk.Label(header, text="InfoSec Chat", style="Title.TLabel").grid(row=0, column=0, sticky="w")
        self.identity = tk.StringVar()
        ttk.Label(header, textvariable=self.identity, justify="right").grid(row=0, column=1, rowspan=2, padx=12)
        self.logout_button = ttk.Button(header, text="登出", command=self.logout)
        self.logout_button.grid(row=0, column=3, rowspan=2)
        self.backup_button = ttk.Button(header, text="備份／恢復", command=self.open_recovery, state="disabled")
        self.backup_button.grid(row=0, column=2, rowspan=2, padx=(0, 8))
        self._key_change = None
        self.backup_key_button = ttk.Button(header, text="建立備份金鑰", command=self.change_backup_key, state="disabled")
        self.backup_key_button.grid(row=0, column=4, rowspan=2, padx=(8, 0))
        self.archive = ArchiveControls(self, header)
        self.body = ttk.Frame(root, padding=(24, 0, 24, 8))
        self.body.grid(row=1, column=0, sticky="nsew")
        self.body.rowconfigure(0, weight=1)
        self.body.columnconfigure(0, weight=1)
        self.status = tk.StringVar(value="就緒")
        ttk.Label(root, textvariable=self.status, padding=(24, 2), style="Muted.TLabel", wraplength=1000).grid(row=2, column=0, sticky="ew")
        self._build_login(server_url)
        self._build_workspace()
        self._clipboard = DesktopClipboard(root, notify=self.status.set)
        self._show_login()
        root.protocol("WM_DELETE_WINDOW", self.close)
        self._poll_id = root.after(40, self._poll)

    def _build_login(self, server_url):
        self.login_frame = ttk.Frame(self.body)
        card = ttk.LabelFrame(self.login_frame, text="登入帳號", padding=28)
        card.place(relx=.5, rely=.45, anchor="center", width=470)
        self.server = tk.StringVar(value=server_url)
        self.username = tk.StringVar(value="alice" if self._demo else "")
        self.password = tk.StringVar()
        self.login_entries = []
        for row, (label, variable) in enumerate((("伺服器網址", self.server), ("帳號", self.username), ("密碼", self.password))):
            ttk.Label(card, text=label).grid(row=row * 2, column=0, columnspan=2, sticky="w", pady=(8, 4))
            entry = ttk.Entry(card, textvariable=variable, show="●" if variable is self.password else "")
            entry.grid(row=row * 2 + 1, column=0, columnspan=2, sticky="ew")
            entry.bind("<Return>", lambda event: self.sign_in())
            self.login_entries.append(entry)
        card.columnconfigure(0, weight=1)
        card.columnconfigure(1, weight=1)
        self.login_button = ttk.Button(card, text="登入", command=self.sign_in)
        self.login_button.grid(row=6, column=0, sticky="ew", pady=(22, 10), padx=(0, 5))
        self.register_button = ttk.Button(card, text="註冊", command=lambda: self.sign_in(register=True))
        self.register_button.grid(row=6, column=1, sticky="ew", pady=(22, 10), padx=(5, 0))
        hint = "離線展示：alice / demo1234\n展示資料僅存於暫存目錄。" if self._demo else "登入後可查看此帳號在本機保存的歷史。"
        ttk.Label(card, text=hint, style="Muted.TLabel", wraplength=400).grid(row=7, column=0, columnspan=2, sticky="w")

    def _tree(self, parent, columns, widths):
        frame = ttk.Frame(parent)
        tree = ttk.Treeview(frame, columns=tuple(columns), show="headings", selectmode="browse")
        for name, width in zip(columns, widths):
            tree.heading(name, text=name)
            tree.column(name, width=width, minwidth=55, stretch=True)
        scroll = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scroll.set)
        tree.pack(side="left", expand=True, fill="both")
        scroll.pack(side="right", fill="y")
        return frame, tree

    def _build_workspace(self):
        self.workspace = ttk.Frame(self.body)
        self.workspace.columnconfigure(1, weight=1)
        self.workspace.rowconfigure(1, weight=1)
        self._build_chat_bar(self.workspace)
        left = ttk.LabelFrame(self.workspace, text="本地會話", padding=10)
        left.grid(row=1, column=0, sticky="ns", padx=(0, 14))
        left.rowconfigure(1, weight=1)
        left.columnconfigure(0, weight=1)
        self.refresh_conversations_button = ttk.Button(left, text="重新整理", command=self.refresh_conversations)
        self.refresh_conversations_button.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        frame, self.conversation_tree = self._tree(left, ("對象", "筆數"), (160, 55))
        frame.grid(row=1, column=0, sticky="nsew")
        self.conversation_tree.bind("<<TreeviewSelect>>", self.select_conversation)
        self.conversation_hint = tk.StringVar(value="尚無本地會話")
        ttk.Label(left, textvariable=self.conversation_hint, style="Muted.TLabel", wraplength=200).grid(row=2, column=0, sticky="w", pady=8)
        right = ttk.Frame(self.workspace)
        right.grid(row=1, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=1)
        search = ttk.LabelFrame(right, text="找人與裝置", padding=6)
        search.grid(row=0, column=0, sticky="ew", pady=(0, 6))
        search.columnconfigure(0, weight=1)
        self.peer_username = tk.StringVar()
        search_entry = ttk.Entry(search, textvariable=self.peer_username)
        search_entry.grid(row=0, column=0, sticky="ew")
        search_entry.bind("<Return>", lambda event: self.find_peer())
        ttk.Button(search, text="查找", command=self.find_peer).grid(row=0, column=1, padx=8)
        self.open_button = ttk.Button(search, text="加入本地會話", command=self.open_conversation, state="disabled")
        self.open_button.grid(row=0, column=2)
        self.peer_status = tk.StringVar(value="輸入對方帳號以查詢有效裝置。")
        ttk.Label(search, textvariable=self.peer_status, style="Muted.TLabel", wraplength=620).grid(row=1, column=0, columnspan=3, sticky="w", pady=2)
        tabs = ttk.Notebook(search)
        tabs.grid(row=2, column=0, columnspan=3, sticky="ew")
        peer_tab = ttk.Frame(tabs)
        frame, self.peer_devices = self._tree(peer_tab, ("裝置", "狀態", "公鑰信任", "裝置 ID"), (110, 70, 90, 250))
        self.peer_devices.heading("狀態", text="註冊狀態")
        self.peer_devices.configure(height=1)
        frame.pack(fill="both", expand=True)
        self._build_peer_chat(peer_tab)
        tabs.add(peer_tab, text="對方裝置")
        own_tab = ttk.Frame(tabs)
        device_actions = ttk.Frame(own_tab)
        device_actions.pack(fill="x", pady=3)
        ttk.Button(device_actions, text="更新裝置", command=self.refresh_devices).pack(side="left")
        self.initialize_button = ttk.Button(device_actions, text="初始化裝置", command=self.initialize_device)
        self.initialize_button.pack(side="left", padx=8)
        self.device_keys_button = ttk.Button(device_actions, text="裝置金鑰…", command=self.open_device_keys)
        self.device_keys_button.pack(side="left")
        self.own_trust_button = ttk.Button(device_actions, text="指紋／信任…", command=self.open_own_trust)
        self.own_trust_button.pack(side="left", padx=6)
        self.device_status = tk.StringVar(value="本機裝置尚未初始化。")
        ttk.Label(device_actions, textvariable=self.device_status, style="Warning.TLabel", wraplength=300).pack(side="left", padx=6)
        self.device_key_status = self.device_status
        frame, self.own_devices = self._tree(own_tab, ("裝置", "狀態", "公鑰信任", "裝置 ID", "本機"), (110, 70, 90, 200, 80))
        self.own_devices.configure(height=1)
        self.own_devices.heading("狀態", text="註冊狀態")
        for tree in (self.own_devices, self.peer_devices):
            tree.bind("<Double-1>", lambda event, widget=tree: self.show_device_info(widget))
            tree.bind("<Return>", lambda event, widget=tree: self.show_device_info(widget))
        self.own_devices.tag_configure("revoked", foreground="#a13b3b")
        frame.pack(fill="both", expand=True)
        tabs.add(own_tab, text="我的裝置")
        history = ttk.LabelFrame(right, text="本地歷史", padding=8)
        history.grid(row=1, column=0, sticky="nsew")
        history.columnconfigure(0, weight=1)
        history.rowconfigure(1, weight=1)
        toolbar = ttk.Frame(history)
        toolbar.grid(row=0, column=0, sticky="ew", pady=(0, 8))
        toolbar.columnconfigure(0, weight=1)
        self.history_title = tk.StringVar(value="選擇左側會話以瀏覽")
        ttk.Label(toolbar, textvariable=self.history_title, style="Section.TLabel").grid(row=0, column=0, sticky="w")
        self.refresh_history_button = ttk.Button(toolbar, text="重新整理", command=self.refresh_history, state="disabled")
        self.refresh_history_button.grid(row=0, column=1)
        self.recent_button = ttk.Button(toolbar, text="補抓最近訊息", command=self.refresh_recent, state="disabled")
        self.recent_button.grid(row=0, column=2, padx=(5, 0))
        message_tab = self._build_chat_tabs(history)
        frame, self.history_tree = self._tree(message_tab, ("時間", "方向", "類型", "安全狀態"), (175, 55, 175, 170))
        self.history_tree.heading("類型", text="內容預覽")
        frame.pack(fill="both", expand=True)
        self.history_tree.bind("<<TreeviewSelect>>", self.select_message)
        self.details = tk.StringVar(value="內容須完成驗證與解密後才能顯示。")
        self._build_chat_details(history)
        footer = ttk.Frame(history)
        footer.grid(row=3, column=0, sticky="ew")
        footer.columnconfigure(0, weight=1)
        self.older_button = ttk.Button(footer, text="載入更早紀錄", command=self.load_older, state="disabled")
        self.older_button.grid(row=0, column=0, sticky="w")
        self._build_composer(history, footer)
        self._peer_trace = self.peer_username.trace_add("write", self._peer_edited)

    def _peer_edited(self, *args):
        self._search_username = None
        self._close_trust()
        self._close_revocation()
        self._clear_selection()
        self._selection_binding = None
        self._peer_trust_states.clear()
        self.peer_result = None
        self.open_button.configure(state="disabled")
        self.peer_devices.delete(*self.peer_devices.get_children())
        self.peer_status.set("輸入對方帳號後按查找。")
        self._chat_controls()

    def _login_busy(self, busy):
        for widget in (*self.login_entries, self.login_button, self.register_button):
            widget.configure(state="disabled" if busy else "normal")
        if self._demo and not busy:
            self.login_entries[0].configure(state="readonly")

    def _show_login(self):
        self.workspace.grid_remove()
        self.login_frame.grid(row=0, column=0, sticky="nsew")
        self.logout_button.configure(state="disabled")
        self.backup_button.configure(state="disabled")
        self._login_busy(False)
        self.identity.set("離線展示" if self._demo else "尚未登入")

    def _clear_workspace(self):
        self.archive.pending = None
        self.archive.state = "locked"
        self.archive.clear()
        self._key_change = None
        self._close_revocation()
        self._close_trust()
        self._own_candidates = ()
        self._peer_trust_states.clear()
        self._safety = None
        self._selection_binding = None
        self._close_device_keys()
        self._close_recovery()
        self.session = self.peer_result = self.selected_peer = self.next_cursor = None
        self.history_rows.clear()
        self._clear_chat()
        for tree in (self.conversation_tree, self.peer_devices, self.own_devices, self.history_tree):
            tree.delete(*tree.get_children())
        self.peer_username.set("")
        self.peer_status.set("輸入對方帳號以查詢有效裝置。")
        self.history_title.set("選擇左側會話以瀏覽")
        self.details.set("內容須完成驗證與解密後才能顯示。")
        self.conversation_hint.set("尚無本地會話")
        self.open_button.configure(state="disabled")
        self.older_button.configure(state="disabled")
        self.refresh_history_button.configure(state="disabled")
        self.recent_button.configure(state="disabled")
        self.initialize_button.configure(state="normal")
        self.device_status.set("本機裝置尚未初始化。")

    def sign_in(self, register=False):
        if self.login_button.instate(("disabled",)):
            return
        server, username, password = self.server.get(), self.username.get(), self.password.get()
        self.password.set("")
        self.worker.reset()
        self._clear_workspace()
        self._login_busy(True)
        self.status.set("正在註冊…" if register else "正在登入…")
        channel = "register" if register else "login"
        self.worker.submit(channel, lambda app: app.register(server, username, password) if register else app.login(server, username, password))

    def logout(self):
        self.worker.reset()
        self._clear_workspace()
        self.password.set("")
        self.username.set("")
        self._show_login()
        self.status.set("已登出")
        self.worker.submit("logout", lambda app: app.logout())

    def refresh_conversations(self):
        if self.session:
            self.worker.submit("conversations", lambda app: app.conversations())

    def refresh_devices(self):
        if self.session:
            self.status.set("正在查詢自己的裝置…")
            self.worker.submit("devices", lambda app: app.own_devices())

    def initialize_device(self):
        if self.session is not None:
            self._close_revocation()
            self._close_trust()
            self._close_device_keys(retain_unlock=True)
            self._close_recovery()
            self._clear_chat()
            self._invalidate_safety()
            # Initialization immediately retires the old binding, including on
            # network failure. Keep accepting later replies for that login.
            self.session = replace(self.session, context=replace(self.session.context, device_id=None))
            self.peer_result = None
            self.open_button.configure(state="disabled")
            self.initialize_button.configure(state="disabled")
            self.device_status.set("正在核對本機身分與裝置…")
            self.worker.submit("device_init", lambda app: app.initialize_device())

    def find_peer(self):
        if not self.session:
            return
        username = self.peer_username.get()
        self._search_username = username
        self.peer_result = None
        self._peer_trust_states.clear()
        self.open_button.configure(state="disabled")
        self.peer_devices.delete(*self.peer_devices.get_children())
        self.peer_status.set("查詢中…")
        self._chat_controls()
        self.worker.submit("peer", lambda app: app.find_peer(username))

    def open_conversation(self):
        if self.peer_result is not None:
            peer = self.peer_result
            self.open_button.configure(state="disabled")
            self.worker.submit("open", lambda app: app.open_conversation(peer))

    def select_conversation(self, event=None):
        selected = self.conversation_tree.selection()
        if selected:
            if self.selected_peer != selected[0]:
                self._clear_selection()
            self.selected_peer = selected[0]
            self.refresh_history()
            self._chat_controls()

    def refresh_history(self):
        if self.session and self.selected_peer:
            self.history_tree.delete(*self.history_tree.get_children())
            self.history_rows.clear()
            self.next_cursor = None
            self.details.set("載入中…")
            self.history_title.set(self.conversation_tree.set(self.selected_peer, "對象") if self.conversation_tree.exists(self.selected_peer) else "本地歷史")
            self.refresh_history_button.configure(state="normal")
            self.recent_button.configure(state="normal")
            self._load_history(None)

    def _load_history(self, cursor):
        peer_id = self.selected_peer
        self.older_button.configure(state="disabled")
        self.worker.submit("history", lambda app: app.history(peer_id, cursor))

    def load_older(self):
        if self.next_cursor and not self.older_button.instate(("disabled",)):
            self._load_history(self.next_cursor)

    def select_message(self, event=None):
        self.archive.clear()
        if self.message_tabs.select() != str(self.messages_tab):
            return
        selection = self.history_tree.selection()
        if selection and selection[0] in self.history_rows:
            row = self.history_rows[selection[0]]
            text = self.chat.text.get(row.message_id)
            if text is not None:
                self.details.set("本次記憶體內容\n" + text)
            else:
                self.details.set(f"訊息 ID：{row.message_id}\n{row.security}；正在確認本次是否有可用內容。")
                message_id = row.message_id
                self._submit_chat("chat_content", lambda app: app.chat_content(message_id))
            self._chat_controls()

    def _fill_devices(self, tree, devices):
        selected = tree.selection()
        tree.delete(*tree.get_children())
        labels = {DeviceAvailability.ACTIVE: "有效", DeviceAvailability.REVOKED: "已撤銷", DeviceAvailability.UNKNOWN: "有效狀態未知"}
        local_id = self.session.context.device_id if self.session else None
        if tree is self.own_devices:
            devices = sorted(devices, key=lambda device: device.device_id != local_id)
        for device in devices:
            values = (device.name, labels[device.availability], "待驗證", device.device_id)
            if tree is self.own_devices:
                values += ("目前本機" if local_id == device.device_id else "—",)
            tree.insert("", "end", iid=device.device_id, values=values, tags=(device.availability.value,))
        target = selected[0] if selected and tree.exists(selected[0]) else (
            local_id if tree is self.own_devices and local_id and tree.exists(local_id) else None)
        if target:
            tree.selection_set(target)
            tree.focus(target)
            tree.see(target)

    def show_device_info(self, tree):
        if self.session is None or not tree.selection():
            return "break"
        candidates = self._own_candidates if tree is self.own_devices else (
            self.peer_result.value.devices if self.peer_result else ())
        candidate = next((item for item in candidates if item.device_id == tree.selection()[0]), None)
        if candidate is not None:
            self._close_device_info()
            self._device_info_dialog = DeviceInfoDialog(self, candidate, own=tree is self.own_devices)
        return "break"

    def _close_device_info(self):
        if self._device_info_dialog is not None:
            self._device_info_dialog.close()

    def refresh_trust_states(self):
        if self.session is None or not self.session.trust_required:
            return
        origin = self.session.context
        if self.peer_result is not None:
            devices = self.peer_result.value.devices
            self.worker.submit("trust_states_peer", lambda app: app.device_trust_states(devices, origin=origin))
        own = self._own_candidates
        if own:
            self.worker.submit("trust_states_own", lambda app: app.device_trust_states(own, origin=origin))

    def _trust_reply(self, reply):
        if reply.channel == "trust_operation":
            if self._trust_dialog:
                self._trust_dialog.reply(reply)
            return True
        if reply.channel == "trust_cancel":
            return True
        if reply.channel not in ("trust_states_peer", "trust_states_own"):
            return False
        if self.session is None:
            return True
        if reply.notice:
            if reply.notice.login_required:
                self.logout()
            else:
                self.status.set(reply.notice.text)
                self._peer_trust_states.clear()
                self._clear_chat()
            return True
        result = reply.value
        if not isinstance(result, AuthenticatedResult) or result.context != self.session.context:
            return True
        peer = reply.channel == "trust_states_peer"
        candidates = self.peer_result.value.devices if peer and self.peer_result else (() if peer else self._own_candidates)
        if tuple(row.candidate for row in result.value.rows) != candidates:
            return True
        if result.value.runtime_id != self.chat.runtime_id:
            return True
        tree = self.peer_devices if peer else self.own_devices
        if result.value.stopped:
            self._clear_chat()
        for row in result.value.rows:
            if tree.exists(row.candidate.device_id):
                tree.set(row.candidate.device_id, "公鑰信任", STATE_LABELS[row.state])
                if peer:
                    self._peer_trust_states[row.candidate.device_id] = row.state
        self._chat_controls()
        return True

    def _reply(self, reply):
        if reply.channel == "archive_change":
            self.archive.reply(reply)
            return
        if reply.channel == "backup_key_change":
            origin = self._key_change
            self._key_change = None
            if self.session is None or self.session.context != origin:
                return
            if reply.notice and reply.notice.login_required:
                self.logout()
                return
            result = reply.value
            if isinstance(result, AuthenticatedResult) and result.context == origin and result.value.status in (
                    BackupStatus.KEY_CREATED, BackupStatus.KEY_ROTATED):
                self.status.set("備份專用金鑰已就緒，備份只包含歷史密文。")
            else:
                self.status.set("備份金鑰操作未確認，請重新初始化並檢查狀態。")
            self.refresh_safety()
            return
        if reply.channel == "revocation_operation":
            if self._revocation_dialog is not None:
                self._revocation_dialog.reply(reply)
            return
        if self._trust_reply(reply):
            return
        if reply.channel.startswith("device_keys_"):
            if self._device_keys_dialog is not None and reply.channel == "device_keys_operation":
                self._device_keys_dialog.reply(reply)
            elif reply.channel == "device_keys_cancel" and isinstance(reply.value, AuthenticatedResult):
                result = reply.value
                if (self.session is not None and (self.session.context.scope, self.session.context.login_id) ==
                        (result.context.scope, result.context.login_id) and result.value.status is not DeviceKeyStatus.NOT_CONFIGURED):
                    self.session = replace(self.session, context=result.context)
                    self._clear_chat()
                    self.device_key_status.set(DEVICE_KEY_LABELS[result.value.status])
                    self.refresh_devices()
            return
        if reply.channel.startswith("recovery_"):
            if self._recovery_dialog is not None:
                self._recovery_dialog.reply(reply)
            return
        if self._chat_reply(reply):
            return
        if reply.notice:
            if reply.notice.login_required:
                self.logout()
            self.status.set(reply.notice.text)
            if reply.channel in ("login", "register"):
                self._login_busy(False)
            if reply.channel == "peer":
                self.peer_status.set("查詢未完成，請重試。")
            if reply.channel == "open" and self.peer_result is not None:
                self.open_button.configure(state="normal")
            if reply.channel == "history":
                self.details.set(reply.notice.text)
                self.older_button.configure(state="normal" if self.next_cursor else "disabled")
            if reply.channel == "device_init":
                self.initialize_button.configure(state="normal")
                self.device_status.set(reply.notice.text)
            return
        value = reply.value
        if reply.channel == "device_init" and isinstance(value, AuthenticatedResult):
            if (self.session is None or value.context.scope != self.session.context.scope
                    or value.context.login_id != self.session.context.login_id):
                return
            self.session = replace(self.session, context=value.context)
        if isinstance(value, AuthenticatedResult) and (self.session is None or value.context != self.session.context):
            return
        if reply.channel == "login":
            self.session = value
            self.login_frame.grid_remove()
            self.workspace.grid(row=0, column=0, sticky="nsew")
            self.logout_button.configure(state="normal")
            self.backup_button.configure(state="normal")
            self.identity.set(f"{value.username}\n{value.context.scope.server_url}")
            self.status.set("已登入。可瀏覽本地歷史；聊天需先初始化並建立安全會話。")
            self.refresh_conversations()
            self._chat_controls()
        elif reply.channel == "register":
            self._login_busy(False)
            self.status.set("註冊成功，請輸入密碼登入。")
        elif reply.channel == "logout":
            pass
        elif reply.channel == "conversations":
            selected = self.selected_peer
            self.conversation_tree.delete(*self.conversation_tree.get_children())
            for item in value.value:
                self.conversation_tree.insert("", "end", iid=item.peer_id, values=(item.title, item.message_count))
            self.conversation_hint.set("" if value.value else "尚無本地會話，可先查找對方帳號。")
            if selected and self.conversation_tree.exists(selected):
                self.conversation_tree.selection_set(selected)
        elif reply.channel == "peer":
            if self.peer_username.get() != self._search_username:
                return
            self.peer_result = value
            peer = value.value
            messages = {PeerStatus.USER_NOT_FOUND: "找不到此帳號。", PeerStatus.NO_ACTIVE_DEVICES: "對方沒有有效裝置，仍可開啟本地歷史。", PeerStatus.CANDIDATES_AVAILABLE: "已找到已註冊裝置；不代表在線。"}
            self.peer_status.set((peer.user.username + "：" if peer.user else "") + messages[peer.status])
            self._fill_devices(self.peer_devices, peer.devices)
            self._peer_trust_states.clear()
            self.refresh_trust_states()
            self.open_button.configure(state="disabled" if peer.user is None else "normal")
            self.status.set("查詢完成")
            self._chat_controls()
        elif reply.channel == "open":
            self.selected_peer = value.value.peer_id
            self.open_button.configure(state="normal" if self.peer_result is not None else "disabled")
            self.refresh_conversations()
            self.status.set("已加入本地會話")
            self._chat_controls()
        elif reply.channel == "devices":
            self._own_candidates = value.value
            self._fill_devices(self.own_devices, value.value)
            self.refresh_trust_states()
            self.status.set("裝置查詢完成" if value.value else "目前沒有已註冊的裝置。")
        elif reply.channel == "device_init":
            messages = {
                DeviceInitStatus.NOT_CONFIGURED: "安全金鑰儲存尚未設定，裝置未就緒。",
                DeviceInitStatus.IDENTITY_MISSING: "尚未提供本機身分，不會自動產生替代金鑰。",
                DeviceInitStatus.KEYS_UNAVAILABLE: "本機金鑰無法使用，裝置未就緒。",
                DeviceInitStatus.DEVICE_NOT_FOUND: "找不到原裝置，請確認身分與後端資料。",
                DeviceInitStatus.REVOKED: "本機裝置已撤銷，不能繼續使用。",
                DeviceInitStatus.KEY_MISMATCH: "本機身分與裝置公鑰不一致，已停止初始化。",
                DeviceInitStatus.REGISTRATION_UNKNOWN: "註冊結果不明，重試時會先查詢核對。",
                DeviceInitStatus.REGISTRATION_CONFLICT: "裝置註冊有衝突，請確認原身分。",
                DeviceInitStatus.PROVIDER_FAILED: "安全身分提供者無法完成操作，裝置未就緒。",
                DeviceInitStatus.STORAGE_FAILED: "無法保存本機裝置狀態，裝置未就緒。",
                DeviceInitStatus.READY: "本機裝置已核對；安全會話尚未建立。",
                DeviceInitStatus.DEVICE_UNAVAILABLE: "伺服器回報原裝置不可用；請查核，不代表本機金鑰已永久撤銷。",
            }
            self.initialize_button.configure(state="normal")
            self.device_status.set(messages[value.value.status])
            self.status.set(messages[value.value.status])
            self.refresh_conversations()
            self.refresh_devices()
        elif reply.channel == "history" and value.value.peer_id == self.selected_peer:
            for row in value.value.rows:
                if not self.history_tree.exists(row.message_id):
                    self.history_tree.insert("", "end", iid=row.message_id, values=(row.created_at, row.direction, row.message_type, row.security))
                    self.history_rows[row.message_id] = row
            self.next_cursor = value.value.next_cursor
            self.older_button.configure(state="normal" if self.next_cursor else "disabled")
            self.details.set("選取一筆紀錄查看中繼資料；內容尚未驗證與解密。" if self.history_rows else "目前沒有本地歷史紀錄。")
            self.status.set(f"已載入 {len(self.history_rows)} 筆本地紀錄")
            self._decorate_history()
            self._chat_controls()

    def _poll(self):
        if self._closed:
            return
        for reply in self.worker.drain():
            self._reply(reply)
        if self._revocation_dialog is not None and (self.session is None or
                (self._revocation_dialog.context.scope, self._revocation_dialog.context.login_id) !=
                (self.session.context.scope, self.session.context.login_id)):
            self._close_revocation()
        if self._trust_dialog is not None and (self.session is None or self._trust_dialog.context != self.session.context):
            self._close_trust()
        if self._recovery_dialog is not None and (self.session is None or self._recovery_dialog.context != self.session.context):
            self._close_recovery()
        if self._device_keys_dialog is not None and (self.session is None or self._device_keys_dialog.context != self.session.context):
            self._close_device_keys()
        self._chat_tick()
        self._chat_controls()
        self._poll_id = self.root.after(40, self._poll)

    def close(self):
        if not self._closed:
            self._closed = True
            self._close_revocation()
            self._close_trust()
            self._close_device_keys()
            self._close_recovery()
            self._clear_chat()
            self.password.set("")
            self.root.after_cancel(self._poll_id)
            self.peer_username.trace_remove("write", self._peer_trace)
            self.details.trace_remove("write", self._details_trace)
            self.worker.close()
            self.root.destroy()

    def change_backup_key(self):
        if self.session is None or self.backup_key_button.instate(("disabled",)):
            return
        origin, rotate = self.session.context, self._safety.can_backup
        prompt = ("輪替備份金鑰？舊金鑰只可用於還原原有備份。" if rotate else
                  "在此裝置建立專用備份金鑰？這不會建立可讀歷史副本，遺失原金鑰也無法補回舊備份。")
        if not messagebox.askokcancel("備份金鑰", prompt, parent=self.root):
            return
        if self.session is None or self.session.context != origin:
            return
        self._close_recovery()
        self._key_change = origin
        self._chat_controls()
        self.status.set("正在更新備份金鑰…")
        self.worker.submit("backup_key_change", lambda app: app.change_backup_key(
            origin=origin, rotate=rotate, confirmed=True), report_discard=True)

    def open_recovery(self):
        if self.session is None:
            return
        if self._recovery_dialog is None:
            self._recovery_dialog = RecoveryDialog(self)
        else:
            self._recovery_dialog.window.lift()

    def open_device_keys(self):
        if self.session is None:
            return
        self._close_trust()
        self._close_revocation()
        if self._device_keys_dialog is None:
            self._device_keys_dialog = DeviceKeysDialog(self)
        else:
            self._device_keys_dialog.window.lift()

    def _close_device_keys(self, *, retain_unlock=False):
        if self._device_keys_dialog is not None:
            self._device_keys_dialog.close(retain_unlock=retain_unlock)

    def _close_recovery(self):
        if self._recovery_dialog is not None:
            self._recovery_dialog.close()

    def open_peer_trust(self):
        self._peer_selected()
        target = self._chat_target()
        if target:
            self._open_trust((target[0].username, target[1].device_id))

    def open_own_trust(self):
        if self.session is None:
            return
        selected = self.own_devices.selection()
        target = ((self.session.username, selected[0]) if selected and selected[0] != self.session.context.device_id else None)
        self._open_trust(target)

    def _open_trust(self, target):
        self._peer_selected()
        self._close_revocation()
        self._close_device_keys(retain_unlock=True)
        self._close_trust()
        self._trust_dialog = TrustDialog(self, target)

    def _close_trust(self):
        if self._trust_dialog is not None:
            self._trust_dialog.close()

    def open_local_revocation(self):
        if self.session is not None and self.session.trust_required:
            self._open_revocation()

    def open_peer_revocation(self, target):
        if self.session is not None and self.session.trust_required and target is not None:
            self._open_revocation(target)

    def _open_revocation(self, target=None):
        self._peer_selected()
        self._close_device_keys(retain_unlock=True)
        self._close_trust()
        self._close_revocation()
        self._clear_chat()
        self._revocation_dialog = RevocationDialog(self, target)

    def _close_revocation(self):
        if self._revocation_dialog is not None:
            self._revocation_dialog.close()
