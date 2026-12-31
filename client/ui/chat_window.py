"""Chat controls for BrowserWindow; all Tk access stays on its main thread."""

import time
import uuid
import tkinter as tk
from tkinter import ttk
from dataclasses import replace

from client.application.auth import AuthenticatedResult, StaleOperationError
from client.application.diagnostic_events import DiagnosticSummary
from client.application.safety import SafetyState
from client.ui.safety_state import LABELS as SAFETY_LABELS
from client.application.browser import SessionView
from client.application.echo_events import EchoOutcome
from client.application.handshake_events import HandshakeIssue
from client.application.lifecycle import ContentStatus, LifecycleStatus
from client.application.messaging_events import HandshakeProgress, PlaintextReceived, RemoteNotice
from client.application.outbox import SendStatus
from client.application.outbox_events import OutboxNotice
from client.application.receive_events import ReceiveOutcome
from client.domain.echo import EchoStatus
from client.domain.receiving import ReceiveStatus
from client.protocol.constants import MAX_PLAINTEXT_BYTES
from client.ui.chat_state import ChatState, DIAGNOSTIC_LABELS, HANDSHAKE_LABELS, LIFECYCLE_LABELS, OUTBOX_LABELS, RECEIVE_LABELS, UiChatReply, transport_error_label


class ChatWindowMixin:
    def _init_chat(self):
        self.chat = ChatState()
        self._chat_epoch = 0
        self._chat_selection_epoch = 0
        self._chat_poll_pending = False
        self._chat_next_poll = 0
        self._chat_busy = set()
        self._chat_connected = False
        self._pending_sends = {}
        self._send_overrides = {}
        self._confirmed = {}
        self._disabled_sessions = set()
        self._safety = None
        self._selection_binding = None

    def _build_chat_bar(self, parent):
        bar = ttk.Frame(parent)
        bar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        bar.columnconfigure(0, weight=1)
        self.connection_status = tk.StringVar(value="尚未啟動連線；請先初始化本機裝置。")
        self.transport_notice = tk.StringVar(value="最近傳輸錯誤：無。")
        self.transport_display = tk.StringVar()
        def display_transport(*_):
            error = self.transport_notice.get()
            self.transport_display.set(self.connection_status.get() if error == "最近傳輸錯誤：無。" else error)
        self.connection_status.trace_add("write", display_transport)
        self.transport_notice.trace_add("write", display_transport)
        display_transport()
        self.transport_notice_entry = ttk.Entry(bar, textvariable=self.transport_display, state="readonly", width=30)
        self.transport_notice_entry.grid(row=0, column=0, sticky="ew")
        self.connect_button = ttk.Button(bar, text="啟動連線", command=self.connect_chat)
        self.connect_button.grid(row=0, column=1, padx=5)
        self.stop_button = ttk.Button(bar, text="停止連線", command=self.stop_chat, state="disabled")
        self.stop_button.grid(row=0, column=2)
        self.safety_refresh_button = ttk.Button(bar, text="重新查核", command=self.refresh_safety, state="disabled")
        self.safety_refresh_button.grid(row=0, column=3, padx=5)

    def _build_peer_chat(self, parent):
        bar = ttk.Frame(parent)
        bar.pack(fill="x", pady=1)
        self.handshake_button = ttk.Button(bar, text="協商安全會話", command=self.handshake_chat, state="disabled")
        self.handshake_button.pack(side="left")
        self.prepare_button = ttk.Button(bar, text="準備接收", command=self.prepare_chat, state="disabled")
        self.prepare_button.pack(side="left", padx=(6, 0))
        self.peer_trust_button = ttk.Button(bar, text="指紋／信任…", command=self.open_peer_trust)
        self.peer_trust_button.pack(side="left", padx=6)
        self.session_status = tk.StringVar(value="請查找帳號並選擇裝置。")
        ttk.Label(bar, textvariable=self.session_status, style="Muted.TLabel", wraplength=210).pack(side="left", padx=8)
        self.peer_devices.bind("<<TreeviewSelect>>", self._peer_selected)

    def _build_chat_tabs(self, history):
        self.message_tabs = ttk.Notebook(history)
        self.message_tabs.grid(row=1, column=0, sticky="nsew")
        self.messages_tab, self.outbox_tab = ttk.Frame(self.message_tabs), ttk.Frame(self.message_tabs)
        self.message_tabs.add(self.messages_tab, text="訊息")
        self.message_tabs.add(self.outbox_tab, text="送件狀態")
        self.receive_tab = ttk.Frame(self.message_tabs)
        self.message_tabs.add(self.receive_tab, text="接收狀態")
        self.message_tabs.bind("<<NotebookTabChanged>>", lambda event: self._select_chat_tab())
        frame, self.outbox_tree = self._tree(self.outbox_tab, ("對象", "狀態", "嘗試次數"), (160, 300, 80))
        frame.pack(fill="both", expand=True)
        self.outbox_tree.bind("<<TreeviewSelect>>", lambda event: self.select_outbox())
        actions = ttk.Frame(self.outbox_tab)
        actions.pack(fill="x", pady=3)
        self.retry_send_button = ttk.Button(actions, text="重試原封包", command=self.retry_send, state="disabled")
        self.retry_send_button.pack(side="left")
        ttk.Label(actions, text="已儲存不代表對方已收到或已讀。", style="Muted.TLabel").pack(side="left", padx=8)
        frame, self.receive_tree = self._tree(self.receive_tab, ("訊息", "狀態"), (240, 300))
        frame.pack(fill="both", expand=True)
        self.receive_tree.bind("<<TreeviewSelect>>", lambda event: self.select_receive())
        return self.messages_tab

    def _select_chat_tab(self):
        selected = self.message_tabs.select()
        if selected == str(self.messages_tab):
            self.select_message()
        elif selected == str(self.outbox_tab):
            self.select_outbox()
        else:
            self.select_receive()

    def select_receive(self):
        selected = self.receive_tree.selection()
        if selected and self.message_tabs.select() == str(self.receive_tab):
            status = self.chat.receive_status.get(selected[0])
            self.details.set("訊息 ID：" + selected[0] + "\n" + RECEIVE_LABELS.get(status, "內容未顯示"))
        self._chat_controls()

    def _render_receives(self):
        selected = self.receive_tree.selection()
        self.receive_tree.delete(*self.receive_tree.get_children())
        for message_id, status in reversed(self.chat.receive_status.items()):
            self.receive_tree.insert("", "end", iid=message_id, values=(message_id, RECEIVE_LABELS.get(status, "內容未顯示")))
        if selected and self.receive_tree.exists(selected[0]):
            self.receive_tree.selection_set(selected[0])

    def _build_chat_details(self, history):
        frame = ttk.Frame(history)
        frame.grid(row=2, column=0, sticky="ew", pady=3)
        self.details_widget = tk.Text(frame, height=2, wrap="word", state="disabled", relief="flat")
        scroll = ttk.Scrollbar(frame, command=self.details_widget.yview)
        self.details_widget.configure(yscrollcommand=scroll.set)
        self.details_widget.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")
        def display(*args):
            self.details_widget.configure(state="normal")
            self.details_widget.delete("1.0", "end")
            self.details_widget.insert("1.0", self.details.get())
            self.details_widget.configure(state="disabled")
        self._details_trace = self.details.trace_add("write", display)
        display()

    def _build_composer(self, history, footer):
        self.retry_receive_button = ttk.Button(footer, text="重試接收／保存", command=self.retry_receive, state="disabled")
        self.retry_receive_button.grid(row=0, column=1, padx=5)
        self.send_button = ttk.Button(footer, text="送出訊息", command=self.send_chat, state="disabled")
        self.send_button.grid(row=0, column=2)
        composer = ttk.Frame(history)
        composer.grid(row=4, column=0, sticky="ew", pady=(3, 0))
        composer.columnconfigure(0, weight=1)
        self.message_input = tk.Text(composer, height=1, wrap="word")
        self.message_input.grid(row=0, column=0, sticky="ew")
        self.message_input.bind("<KeyRelease>", lambda event: self._chat_controls())
        def changed(event):
            if self.message_input.edit_modified():
                self.message_input.edit_modified(False)
                self._chat_controls()
        self.message_input.bind("<<Modified>>", changed)

    def _clear_chat(self, *, runtime_id=None, advance_epoch=True):
        self._close_device_info()
        if advance_epoch:
            self._chat_epoch += 1
            self._chat_selection_epoch += 1
            self._chat_poll_pending = False
            self.worker.cancel_channels("chat_")
        self.chat.reset(runtime_id)
        self._chat_connected = False
        self._chat_busy.clear()
        self._pending_sends.clear()
        self._send_overrides.clear()
        self._confirmed.clear()
        self._disabled_sessions.clear()
        self.message_input.delete("1.0", "end")
        self.outbox_tree.delete(*self.outbox_tree.get_children())
        self.receive_tree.delete(*self.receive_tree.get_children())
        self.details.set("本次明文已清除；歷史內容需有可用金鑰才能顯示。")
        self.session_status.set("安全會話尚未建立。")
        self.connection_status.set("尚未啟動連線；請先初始化本機裝置。")
        self.transport_notice.set("最近傳輸錯誤：無。")
        self._decorate_history()
        self._chat_controls()

    def _submit_chat(self, channel, operation):
        epoch = self._chat_epoch
        selection_epoch = self._chat_selection_epoch
        context = self.session.context if self.session else None
        runtime = self.chat.runtime_id
        async def invoke(app):
            try:
                if context is not None:
                    app.check_ui_action(context, runtime, updates=channel == "chat_updates",
                        strict_runtime=channel not in ("chat_updates", "chat_connect", "chat_safety"))
                return UiChatReply(epoch, await operation(app), context=context, runtime_id=runtime,
                                   selection_epoch=selection_epoch)
            except StaleOperationError:
                raise
            except Exception as error:
                from client.ui.worker import error_notice
                return UiChatReply(epoch, None, error_notice(error), context, runtime, selection_epoch)
        self.worker.submit(channel, invoke, report_discard=channel == "chat_updates")

    def _peer_selected(self, event=None):
        target = self._chat_target()
        binding = (target[0].id, target[1].device_id) if target else None
        if binding != self._selection_binding:
            self._selection_binding = binding
            self._close_trust()
            self._close_revocation()
            self._clear_selection()
        self._chat_controls()

    def _clear_selection(self):
        # Changing a view must not cancel an encryption/commit owned by this login.
        # Runtime retirement still uses _clear_chat and cancels all chat channels.
        self._chat_selection_epoch += 1
        self._close_device_info()
        self.chat.text.clear()
        self.chat.text_peers.clear()
        self.message_input.delete("1.0", "end")
        for tree in (self.history_tree, self.outbox_tree, self.receive_tree):
            tree.selection_remove(tree.selection())
        self.details.set("已清除選取內容；請選擇對方裝置或歷史紀錄。")
        self._decorate_history()
        self._chat_controls()

    def _prevent_peer_chat(self, user, device):
        """Clear the affected view without cancelling another peer's worker."""
        peer = user, device
        target = self._chat_target()
        selected_peer = target is not None and (target[0].id, target[1].device_id) == peer
        self.chat.forget_peer(*peer)
        affected = {identifier for identifier, item in self.chat.outbox.items()
                    if (item.peer_id, item.recipient_device_id) == peer}
        affected.update(identifier for identifier, item in self._pending_sends.items() if item[:2] == peer)
        selected_outbox = self.outbox_tree.selection()
        selected_history = self.history_tree.selection()
        row = self.history_rows.get(selected_history[0]) if selected_history else None
        selected_content = (selected_outbox and selected_outbox[0] in affected
                            or row is not None and (row.session_id in self.chat.denied_sessions
                                or (self.selected_peer, row.peer_device_id) == peer))
        for identifier in affected:
            self.chat.text.pop("local:" + identifier, None)
            self.chat.text_peers.pop("local:" + identifier, None)
            server_id = self._confirmed.get(identifier)
            if server_id:
                self.chat.text.pop(server_id, None)
                self.chat.text_peers.pop(server_id, None)
            self._pending_sends.pop(identifier, None)
        for identifier, item in self.history_rows.items():
            if item.session_id in self.chat.denied_sessions or (self.selected_peer, item.peer_device_id) == peer:
                self.chat.text.pop(identifier, None)
                self.chat.text_peers.pop(identifier, None)
        self._peer_trust_states[device] = "revoked"
        if selected_peer or selected_content:
            self._chat_selection_epoch += 1
            self._close_device_info()
            self.message_input.delete("1.0", "end")
            self.details.set("已清除指定裝置的本次明文；該裝置已禁止通訊及重送。")
        self._decorate_history()
        self._chat_controls()

    def refresh_safety(self):
        if self.session is None or not self.session.trust_required or "security" in self._chat_busy:
            return
        origin = self.session.context
        self._chat_busy.add("security")
        self._chat_controls()
        self._submit_chat("chat_safety", lambda app: app.client_safety(origin=origin, probe=True))

    def _invalidate_safety(self):
        self._safety = None
        self._chat_controls()

    def _chat_tick(self):
        if self.archive.expires is not None and time.time() >= self.archive.expires:
            self.archive.clear()
        if self.session is not None and not self._chat_poll_pending and time.monotonic() >= self._chat_next_poll:
            self._chat_poll_pending = True
            self._chat_next_poll = time.monotonic() + .35
            self._submit_chat("chat_updates", lambda app: app.chat_updates())

    def _chat_target(self):
        selected = self.peer_devices.selection()
        peer = self.peer_result.value if self.peer_result is not None else None
        if peer is None or peer.user is None or not selected:
            return None
        candidate = next((item for item in peer.devices if item.device_id == selected[0]), None)
        if candidate is None:
            return None
        return peer.user, candidate

    def _chat_controls(self):
        target = self._chat_target()
        trusted = (target is not None and (not self.session.trust_required or
                   self._peer_trust_states.get(target[1].device_id) == "trusted"))
        active = self.chat.active_session(target[0].id, target[1].device_id) if target else None
        if active and active.session_id in self._disabled_sessions:
            active = None
        logged = self.session is not None
        formal = logged and self.session.trust_required
        safety = self._safety if formal else None
        self.archive.refresh(safety)
        usable = not formal or safety is not None and safety.state is SafetyState.CONNECTED
        self.connect_button.configure(state="normal" if logged and "connect" not in self._chat_busy and not self._chat_connected
            and (not formal or safety is not None and safety.can_connect) else "disabled")
        stopping = safety.can_stop if safety else self._chat_connected or self.chat.runtime_id is not None
        self.stop_button.configure(state="normal" if logged and stopping else "disabled")
        self.stop_button.configure(text="重試清理" if safety and safety.state is SafetyState.CLOSE_FAILED else "停止連線")
        self.safety_refresh_button.configure(state="normal" if formal and "security" not in self._chat_busy else "disabled")
        self.backup_key_button.configure(
            state="normal" if safety and safety.can_manage_backup_key and self._key_change is None else "disabled",
            text="輪替備份金鑰" if safety and safety.can_backup else "建立備份金鑰")
        if formal:
            self.initialize_button.configure(state="normal" if safety and safety.can_initialize else "disabled")
            self.backup_button.configure(state="normal" if safety and safety.can_backup and self._key_change is None else "disabled",
                                         text="備份／恢復" if safety and safety.can_backup else "備份／恢復（未就緒）")
        self.peer_trust_button.configure(state="normal" if target else "disabled")
        self.handshake_button.configure(state="normal" if usable and self._chat_connected and trusted and "handshake" not in self._chat_busy else "disabled")
        self.prepare_button.configure(state="normal" if usable and self._chat_connected and trusted and "prepare" not in self._chat_busy else "disabled")
        ready = usable and self._chat_connected and trusted and active is not None and self.selected_peer == target[0].id
        text = self.message_input.get("1.0", "end-1c")
        self.send_button.configure(state="normal" if ready and text.strip() and "send" not in self._chat_busy else "disabled")
        self.session_status.set("安全會話就緒；非已讀回條。" if ready else
                                "先準備接收，再協商。" if target else "請選擇對方裝置。")
        selected = self.outbox_tree.selection()
        item = self.chat.outbox.get(selected[0]) if selected else None
        pending = self._pending_sends.get(selected[0]) if selected else None
        retryable = ((item is not None and item.state in ("pending", "unknown") and item.session_id is not None)
                     or (pending is not None and self._send_overrides.get(selected[0]) == SendStatus.LOCAL_SAVE_FAILED))
        peer_ready = self.chat.active_session(item.peer_id, item.recipient_device_id) if item else (
            self.chat.active_session(pending[0], pending[1]) if pending else None)
        self.retry_send_button.configure(state="normal" if usable and self._chat_connected and retryable and peer_ready and "send" not in self._chat_busy else "disabled")
        selected = self.receive_tree.selection() if self.message_tabs.select() == str(self.receive_tab) else self.history_tree.selection()
        status = self.chat.receive_status.get(selected[0]) if selected else None
        self.retry_receive_button.configure(state="normal" if usable and self._chat_connected and status in (
            ReceiveStatus.PENDING_SAVE_FAILED, ReceiveStatus.STATE_SAVE_FAILED) and "receive" not in self._chat_busy else "disabled")

    def connect_chat(self):
        self._chat_controls()
        if self.session is None or self._chat_connected or "connect" in self._chat_busy or self.connect_button.instate(("disabled",)):
            return
        self._clear_chat()
        self._chat_busy.add("connect")
        self.connection_status.set("正在建立連線…")
        self._chat_controls()
        self._submit_chat("chat_connect", lambda app: app.chat_connect())

    def stop_chat(self):
        self._clear_chat(runtime_id=self.chat.runtime_id)
        self._submit_chat("chat_stop", lambda app: app.chat_stop())

    def handshake_chat(self):
        self._peer_selected()
        self._chat_controls()
        target = self._chat_target()
        if not self._chat_connected or not target or self.handshake_button.instate(("disabled",)):
            return
        user, device = target
        self._chat_busy.add("handshake")
        self.status.set("正在核對裝置信任並協商…")
        self._chat_controls()
        self._submit_chat("chat_handshake", lambda app: app.chat_handshake(user.username, device.device_id))

    def prepare_chat(self):
        self._peer_selected()
        self._chat_controls()
        target = self._chat_target()
        if not target or self.prepare_button.instate(("disabled",)):
            return
        user, device = target
        self._chat_busy.add("prepare")
        self._chat_controls()
        self._submit_chat("chat_prepare", lambda app: app.chat_prepare_peer(user.username, device.device_id))

    def send_chat(self):
        self._chat_controls()
        if self.send_button.instate(("disabled",)):
            return
        user, device = self._chat_target()
        session = self.chat.active_session(user.id, device.device_id)
        text = self.message_input.get("1.0", "end-1c")
        try:
            if len(text.encode("utf-8")) > MAX_PLAINTEXT_BYTES:
                raise ValueError
        except (ValueError, UnicodeError):
            self.status.set("訊息過長或文字格式無效，請縮短後再送出。")
            return
        local_id = str(uuid.uuid4())
        while len(self._pending_sends) >= 100:
            old = next(iter(self._pending_sends))
            self._pending_sends.pop(old, None)
            self._send_overrides.pop(old, None)
            self._confirmed.pop(old, None)
        self._pending_sends[local_id] = (user.id, device.device_id, session.session_id)
        self.chat.remember("local:" + local_id, text, peer=(user.id, device.device_id))
        self.message_input.delete("1.0", "end")
        self._chat_busy.add("send")
        self.status.set("正在準備並保存加密訊息…")
        self.message_tabs.select(self.outbox_tab)
        self._render_outbox()
        self.outbox_tree.selection_set(local_id)
        self.select_outbox()
        self._chat_controls()
        self._submit_chat("chat_send", lambda app: app.chat_send(local_id=local_id, session_id=session.session_id,
                          peer_user_id=user.id, peer_device_id=device.device_id, text=text))

    def retry_send(self):
        selected = self.outbox_tree.selection()
        if not selected or self.retry_send_button.instate(("disabled",)):
            return
        local_id = selected[0]
        self._chat_busy.add("send")
        self._chat_controls()
        self._submit_chat("chat_send", lambda app: app.chat_retry_send(local_id))

    def retry_receive(self):
        selected = self.receive_tree.selection() if self.message_tabs.select() == str(self.receive_tab) else self.history_tree.selection()
        if not selected or self.retry_receive_button.instate(("disabled",)):
            return
        message_id = selected[0]
        pending = self.chat.receive_status[message_id] == ReceiveStatus.PENDING_SAVE_FAILED
        self._chat_busy.add("receive")
        self._chat_controls()
        self._submit_chat("chat_receive", lambda app: app.chat_retry_receive(message_id, pending=pending))

    def refresh_recent(self):
        if self.session and self.selected_peer:
            peer, device = self.selected_peer, self.session.context.device_id
            self._submit_chat("chat_recent", lambda app: app.refresh_recent_history(peer, device_id=device))

    def _send_label(self, local_id, item=None):
        if local_id in self._confirmed or item is not None and item.state == "stored":
            return OUTBOX_LABELS["stored"]
        special = self._send_overrides.get(local_id)
        labels = {SendStatus.LOCAL_SAVE_FAILED: "本機保存失敗（原加密結果仍在記憶體）",
                  SendStatus.RESOURCE_LIMIT: "安全資源已達上限／未送出（保留既有會話）",
                  SendStatus.STATE_SAVE_FAILED: "本機送件狀態保存失敗", SendStatus.PREPARATION_FAILED: "加密準備失敗／未送出",
                  SendStatus.NOT_READY: "會話未就緒／未送出", SendStatus.STORAGE_UNAVAILABLE: "本機儲存無法使用／未送出"}
        transient = {SendStatus.AWAITING_CONFIRMATION: "等待伺服器確認", SendStatus.RESULT_UNKNOWN: "結果不明",
                     SendStatus.QUEUE_BLOCKED: "待送出（前一筆尚待確認）"}
        label = labels.get(special, OUTBOX_LABELS.get(item.state, "準備中") if item else transient.get(special, "準備中"))
        notice = self.chat.send_notices.get(local_id)
        if notice is not None and self.chat._notice_current(notice):
            label += "（伺服器提示，結果未確認）"
        return label

    def _render_outbox(self):
        selected = self.outbox_tree.selection()
        self.outbox_tree.delete(*self.outbox_tree.get_children())
        identifiers = list(dict.fromkeys((*reversed(self._pending_sends), *self.chat.outbox)))[:100]
        for local_id in identifiers:
            item = self.chat.outbox.get(local_id)
            pending = self._pending_sends.get(local_id)
            peer = item.peer_id if item else pending[0]
            title = self.conversation_tree.set(peer, "對象") if self.conversation_tree.exists(peer) else "其他會話"
            self.outbox_tree.insert("", "end", iid=local_id, values=(title, self._send_label(local_id, item), item.attempts if item else 0))
        if selected and self.outbox_tree.exists(selected[0]):
            self.outbox_tree.selection_set(selected[0])

    def select_outbox(self):
        selected = self.outbox_tree.selection()
        if selected and self.message_tabs.select() == str(self.outbox_tab):
            local_id = selected[0]
            text = self.chat.text.get("local:" + local_id, "本次明文已不可用；重試只會使用原加密封包。")
            notice = self.chat.send_notices.get(local_id)
            hint = (transport_error_label(notice.code) + "\n此為未簽章的封包提示，不代表送達或本機撤銷。\n"
                    if notice is not None and self.chat._notice_current(notice) else "")
            self.details.set(self._send_label(local_id, self.chat.outbox.get(local_id)) + "\n" + hint + text)
        self._chat_controls()

    def _decorate_history(self):
        for message_id, row in self.history_rows.items():
            if self.history_tree.exists(message_id):
                status = self.chat.receive_status.get(message_id)
                label = RECEIVE_LABELS.get(status, row.security)
                if message_id in self._confirmed.values():
                    label = OUTBOX_LABELS["stored"]
                text = self.chat.text.get(message_id)
                preview = text.replace("\n", " ")[:90] if text is not None else "內容未顯示"
                self.history_tree.item(message_id, values=(row.created_at, row.direction, preview, label))

    def _chat_event(self, event):
        if isinstance(event, OutboxNotice) and (self.session is None or event.context != self.session.context
                                               or event.local_id in self._confirmed):
            return
        if isinstance(event, PlaintextReceived) and (event.header.sender_id, event.header.sender_device_id) in self.chat.denied_peers:
            return
        if isinstance(event, HandshakeProgress) and (event.session.peer_user_id, event.session.peer_device_id) in self.chat.denied_peers:
            return
        self.chat.apply(event)
        if isinstance(event, DiagnosticSummary):
            text = "、".join(f"{DIAGNOSTIC_LABELS[kind]} {count} 件" for kind, count in event.counts)
            self.status.set("已彙整重複提示：" + text + "。")
        elif isinstance(event, HandshakeIssue):
            self.status.set(HANDSHAKE_LABELS.get(event.reason, "安全會話尚未就緒。"))
            if event.session_id:
                self._disabled_sessions.add(event.session_id)
        elif isinstance(event, HandshakeProgress):
            self.status.set("安全會話已確認。" if event.session.state == "active" else "安全會話協商中…")
        elif isinstance(event, RemoteNotice):
            if event.kind == "key_exchange_ack":
                self.status.set("伺服器已回覆握手傳輸提示；仍需完成安全確認。")
            else:
                text = transport_error_label(event.code)
                self.status.set(text)
                # Keep the last error available when a subsequent timeout or ACK
                # updates the status bar. This metadata never changes trust.
                self.transport_notice.set("最近傳輸錯誤：" + text)
        elif isinstance(event, OutboxNotice):
            if self.chat.send_notices.get(event.local_id) is not event:
                return
            text = "送件 " + event.local_id + "：" + transport_error_label(event.code)
            self.status.set(text + "；結果仍未確認。")
            self.transport_notice.set("最近傳輸錯誤：" + text + "（未簽章的封包提示）")
            self._render_outbox()
            if self.outbox_tree.selection() == (event.local_id,):
                self.select_outbox()
        elif isinstance(event, ReceiveOutcome):
            self.chat.receive(event.message_id, event.status)
            self.status.set(RECEIVE_LABELS.get(event.status, "訊息處理狀態已更新。"))
        elif isinstance(event, EchoOutcome):
            if event.status in (EchoStatus.CONFIRMED, EchoStatus.DUPLICATE):
                self.chat.send_notices.pop(event.local_id, None)
                self._confirmed[event.local_id] = event.server_message_id
                while len(self._confirmed) > 256:
                    self._confirmed.pop(next(iter(self._confirmed)))
                text = self.chat.text.get("local:" + event.local_id)
                if text is not None:
                    self.chat.remember(event.server_message_id, text,
                        peer=self.chat.text_peers.get("local:" + event.local_id))
                self.status.set(OUTBOX_LABELS["stored"])
                if self.outbox_tree.selection() == (event.local_id,):
                    self.select_outbox()
            elif event.status not in (EchoStatus.IGNORED, EchoStatus.INCOMING, EchoStatus.NOT_MESSAGE):
                self.status.set("送件回聲未能確認，請查看本機送件狀態。")

    def _chat_update(self, update):
        view, batch = update.view, update.batch
        safety = getattr(update, "safety", None)
        if safety is not None and self._safety is not None and safety.revision < self._safety.revision:
            return
        if batch.runtime_id != view.runtime_id or (batch.context is not None and batch.context != self.session.context):
            return
        if self.chat.runtime_id != view.runtime_id:
            self._clear_chat(runtime_id=view.runtime_id, advance_epoch=False)
        if view.status == LifecycleStatus.STARTING:
            self._chat_busy.add("connect")
        elif view.status == LifecycleStatus.CONNECTED:
            self._chat_busy.discard("connect")
        self._safety = getattr(update, "safety", None)
        if self.archive.pending is None:
            self.archive.state = getattr(update, "archive_state", "locked")
            if self.archive.state == "locked":
                self.archive.clear()
        self._chat_connected = view.status == LifecycleStatus.CONNECTED and (not self.session.trust_required or
            self._safety is not None and self._safety.state is SafetyState.CONNECTED)
        self.connection_status.set(SAFETY_LABELS[self._safety.state] if self._safety is not None and
            self._safety.state not in (SafetyState.READY, SafetyState.STARTING, SafetyState.CONNECTED) else LIFECYCLE_LABELS[view.status])
        if self._safety is not None:
            self.device_status.set(SAFETY_LABELS[self._safety.state])
        refresh = False
        self.chat.outbox = {item.local_id: item for item in update.outbox}
        self.chat.prune_notices()
        for event in batch.events:
            if event.context != self.session.context:
                continue
            self._chat_event(event)
            if (isinstance(event, PlaintextReceived)
                    or isinstance(event, ReceiveOutcome) and event.message_id is not None
                    or isinstance(event, EchoOutcome) and event.local_id is not None):
                refresh = True
        self.chat.sessions = {session.session_id: session for session in update.sessions[-128:]
                              if (session.peer_user_id, session.peer_device_id) not in self.chat.denied_peers}
        self._disabled_sessions.intersection_update(self.chat.sessions)
        self._render_outbox()
        self._render_receives()
        self._decorate_history()
        self._chat_controls()
        if refresh:
            self.refresh_conversations()
            self.refresh_history()

    def _chat_reply(self, reply):
        if not reply.channel.startswith("chat_"):
            return False
        if reply.channel == "chat_updates":
            self._chat_poll_pending = False
        if reply.discarded:
            if reply.channel == "chat_safety":
                self._chat_busy.discard("security")
            return True
        if reply.notice:
            self._chat_busy.discard({"chat_connect": "connect", "chat_handshake": "handshake", "chat_send": "send",
                                     "chat_receive": "receive", "chat_prepare": "prepare"}.get(reply.channel))
            self._chat_controls()
            return False
        tagged = reply.value
        if type(tagged) is not UiChatReply or tagged.epoch != self._chat_epoch:
            return True
        selection_changed = (tagged.selection_epoch is not None
                             and tagged.selection_epoch != self._chat_selection_epoch)
        if tagged.context is not None and (self.session is None or
                (tagged.context.scope, tagged.context.login_id) != (self.session.context.scope, self.session.context.login_id)):
            return True
        if tagged.notice:
            if tagged.context is not None and tagged.context != self.session.context:
                return True
            if reply.channel not in ("chat_connect", "chat_stop", "chat_safety", "chat_updates") and tagged.runtime_id != self.chat.runtime_id:
                return True
            self._chat_busy.discard({"chat_connect": "connect", "chat_handshake": "handshake", "chat_send": "send",
                                    "chat_receive": "receive", "chat_safety": "security", "chat_prepare": "prepare"}.get(reply.channel))
            if selection_changed and reply.channel not in ("chat_updates", "chat_safety", "chat_connect", "chat_stop"):
                self._chat_controls()
                return True
            if tagged.notice.login_required:
                self.logout()
                self.status.set(tagged.notice.text)
                return True
            if not selection_changed:
                self.status.set(tagged.notice.text)
            if reply.channel == "chat_handshake" and not selection_changed:
                self._peer_trust_states.clear()
                self.refresh_trust_states()
            self._chat_controls()
            return True
        result = tagged.value
        if not isinstance(result, AuthenticatedResult) or self.session is None:
            return True
        if (result.context.scope, result.context.login_id) != (self.session.context.scope, self.session.context.login_id):
            return True
        if reply.channel == "chat_updates":
            if result.context != self.session.context:
                self._clear_chat()
                self.session = replace(self.session, context=result.context)
            self._chat_update(result.value)
            return True
        if reply.channel == "chat_safety":
            if result.context != self.session.context:
                return True
            self._chat_busy.discard("security")
            self._safety = result.value
            if self._safety is not None:
                self.device_status.set(SAFETY_LABELS[self._safety.state])
                self.connection_status.set(SAFETY_LABELS[self._safety.state])
            self._chat_controls()
            return True
        if result.context != self.session.context:
            return True
        if selection_changed and reply.channel in ("chat_content", "chat_recent"):
            return True
        if reply.channel == "chat_recent":
            self.status.set(f"已補抓 {result.value.fetched} 筆，新增 {result.value.inserted} 筆；最多最近 100 筆，非完整歷史。")
            self.refresh_conversations()
            self.refresh_history()
            return True
        action = result.value
        if reply.channel in ("chat_connect", "chat_stop"):
            self._chat_busy.discard("connect")
            if self.chat.runtime_id != action.runtime_id:
                self._clear_chat(runtime_id=action.runtime_id, advance_epoch=False)
            self.connection_status.set(LIFECYCLE_LABELS[action.value.status])
            self._chat_connected = action.value.status == LifecycleStatus.CONNECTED
            if self._chat_connected:
                self.refresh_trust_states()
        elif action.runtime_id != self.chat.runtime_id:
            return True
        elif reply.channel == "chat_prepare":
            self._chat_busy.discard("prepare")
            if not selection_changed:
                self.status.set("已核對信任並準備接收；請由任一端協商安全會話。")
        elif reply.channel == "chat_handshake":
            self._chat_busy.discard("handshake")
            if selection_changed:
                self.chat.apply(action.value)
            else:
                self._chat_event(action.value)
        elif reply.channel == "chat_send":
            self._chat_busy.discard("send")
            result = action.value
            notice = self.chat.send_notices.get(result.local_id)
            if notice is not None and notice.attempt_count != result.attempt_count:
                self.chat.send_notices.pop(result.local_id, None)
            self._send_overrides[result.local_id] = result.status
            if not selection_changed:
                self.status.set(self._send_label(result.local_id, self.chat.outbox.get(result.local_id)))
            self._render_outbox()
            if not selection_changed and self.outbox_tree.exists(result.local_id):
                self.outbox_tree.selection_set(result.local_id)
                self.select_outbox()
        elif reply.channel == "chat_receive":
            self._chat_busy.discard("receive")
            self.chat.receive(action.value.message_id, action.value.status)
            if not selection_changed:
                self.status.set(RECEIVE_LABELS.get(action.value.status, "接收狀態已更新。"))
                self.refresh_history()
        elif reply.channel == "chat_content":
            content = action.value
            row = self.history_rows.get(content.message_id)
            peer = (self.selected_peer, row.peer_device_id) if row is not None else None
            if row is not None and (row.session_id in self.chat.denied_sessions or peer in self.chat.denied_peers):
                return True
            selected = self.history_tree.selection()
            if selected and selected[0] == content.message_id and self.message_tabs.select() == str(self.messages_tab):
                if content.status == ContentStatus.AVAILABLE and content.plaintext is not None:
                    self.chat.remember(content.message_id, content.plaintext.decode("utf-8", errors="replace"), peer=peer)
                    self.details.set("已驗證的本次記憶體內容\n" + self.chat.text[content.message_id])
                elif (content.status in (ContentStatus.ARCHIVED_RECEIVED, ContentStatus.ARCHIVED_SENT)
                      and content.plaintext is not None and content.expires_at > time.time()
                      and self.archive.pending is None and self.archive.state in ("enabled", "read_only", "failed")
                      and self._safety and self._safety.can_manage_backup_key):
                    label = ("本機送出紀錄，未確認對方已讀" if content.status == ContentStatus.ARCHIVED_SENT
                             else "接收時已驗證")
                    self.archive.expires = content.expires_at
                    self.details.set(f"本機加密副本（{label}）\n" + content.plaintext.decode("utf-8", errors="replace"))
                else:
                    labels = {ContentStatus.REVOKED: "裝置已撤銷，內容無法顯示。", ContentStatus.NOT_FOUND: "找不到本機訊息。",
                              ContentStatus.UNSUPPORTED: "舊版或未支援格式，內容未顯示。"}
                    self.details.set(f"訊息 ID：{content.message_id}\n" + labels.get(content.status,
                                     "缺少可用金鑰或本次明文；內容仍未驗證或無法顯示。"))
                self._decorate_history()
        self._chat_controls()
        self._chat_next_poll = 0
        return True
