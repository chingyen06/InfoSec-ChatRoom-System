"""Small presentation state: fixed labels and bounded, memory-only text."""

from collections import OrderedDict
from dataclasses import dataclass

from client.application.handshake_events import HandshakeFailure
from client.application.diagnostic_events import DiagnosticKind
from client.application.lifecycle import LifecycleStatus
from client.application.messaging_events import HandshakeProgress, PlaintextReceived
from client.application.outbox_events import OutboxNotice
from client.domain.receiving import ReceiveStatus

LIFECYCLE_LABELS = {
    LifecycleStatus.STOPPED: "尚未啟動連線。", LifecycleStatus.STARTING: "正在建立連線…",
    LifecycleStatus.CONNECTED: "連線已建立；請選擇裝置並協商安全會話。",
    LifecycleStatus.SIGNED_OUT: "尚未登入。", LifecycleStatus.REAUTH_REQUIRED: "登入已失效，請重新登入。",
    LifecycleStatus.NOT_CONFIGURED: "安全身分／信任提供者尚未設定，聊天未就緒。",
    LifecycleStatus.IDENTITY_UNAVAILABLE: "本機裝置未就緒，請先初始化。",
    LifecycleStatus.REVOKED: "本機裝置已撤銷，無法收發訊息。",
    LifecycleStatus.CONNECTION_LOST: "連線已中斷，請重新連線與協商。",
    LifecycleStatus.CLOSE_FAILED: "舊連線尚未完成清理，暫時不能重新啟動。",
    LifecycleStatus.FAILED: "連線無法啟動，請確認身分與伺服器狀態。",
    LifecycleStatus.DEVICE_AUTHENTICATION_FAILED: "裝置認證失敗，未開放聊天；請確認身分與伺服器設定。",
    LifecycleStatus.DEVICE_AUTHENTICATION_TIMEOUT: "裝置認證逾時，連線已停止；請重新確認後再連線。",
    LifecycleStatus.DEVICE_UNAVAILABLE: "裝置回報不可用；已停止連線，請重新查核，尚未確認本機永久撤銷。",
    LifecycleStatus.OVERLOADED: "接收異常或待處理事件過多，連線已停止；請確認後重新連線並協商。",
}
DIAGNOSTIC_LABELS = {
    DiagnosticKind.RESOURCE_LIMIT: "安全資源上限",
    DiagnosticKind.PROTOCOL: "協定拒絕", DiagnosticKind.RECEIVE: "接收異常",
    DiagnosticKind.ECHO: "回聲拒絕", DiagnosticKind.PEER_UNAVAILABLE: "對方不可用提示",
    DiagnosticKind.REMOTE_ERROR: "遠端錯誤提示", DiagnosticKind.REMOTE_ACK: "握手傳輸提示",
}
HANDSHAKE_LABELS = {
    HandshakeFailure.RESOURCE_LIMIT: "安全資源已達上限；保留既有會話。請手動處理閒置會話，必要時停止並重新連線。",
    HandshakeFailure.UNTRUSTED: "裝置信任尚未確認，已停止協商。",
    HandshakeFailure.KEY_MISMATCH: "裝置公鑰不符，已停止協商。",
    HandshakeFailure.PEER_UNAVAILABLE: "對方裝置可能離線；此提示不代表已撤銷。",
    HandshakeFailure.TIMEOUT: "安全會話協商逾時，請重新協商。",
    HandshakeFailure.SEND_FAILED: "封包送出結果不明，原會話已停止使用。",
    HandshakeFailure.TRUST_CHANGED: "裝置信任已改變，請重新確認。",
    HandshakeFailure.TRUST_UNCONFIRMED: "無法連上伺服器確認對方裝置，安全會話已停止；請確認網路後重新協商。",
    HandshakeFailure.PROTOCOL_FAILED: "安全驗證失敗，訊息未交付。",
}
TRANSPORT_ERROR_LABELS = {
    "device_offline": "對方選定的裝置未連線；請比對兩端裝置 ID，確認該裝置已啟動連線，再重新協商。",
    "recipient_not_found": "找不到對方帳號；請重新查找帳號及裝置。",
    "device_not_found": "找不到對應裝置；請重新查找並比對兩端裝置 ID。",
    "device_revoked": "裝置被伺服器回報為不可用；請重新查核裝置狀態，此提示不代表本機永久撤銷。",
    "device_required": "連線缺少裝置識別；請停止連線、確認初始化後重新啟動連線。",
    "identity_mismatch": "協商封包的帳號、裝置或方向不符；請比對兩端選定裝置後重新連線。",
    "unknown_session": "伺服器找不到對應的協商起始封包；請重新協商。",
    "session_conflict": "協商識別碼與既有裝置組合衝突；請停止連線後重新啟動並協商。",
    "invalid_message": "伺服器拒絕封包格式；請回報此錯誤碼以核對 Client／Backend 版本。",
    "server_error": "伺服器暫時無法處理封包；請稍後再試，送件結果請查看送件狀態。",
    "duplicate_sequence": "伺服器回報封包序號衝突；請查看送件狀態，不要另送相同訊息。",
    "downgrade_rejected": "伺服器拒絕較低安全版本的封包；請確認兩端使用相容版本。",
    "auth_required": "連線需要裝置認證；請確認初始化後重新連線。",
    "auth_failed": "裝置認證被伺服器拒絕；請重新查核本機裝置後連線。",
    "challenge_expired": "裝置認證挑戰已逾時；請重新連線。",
}


def transport_error_label(code):
    """Only display known API codes and local text, never remote error details."""
    if type(code) is str and code in TRANSPORT_ERROR_LABELS:
        return f"伺服器回報（{code}）：{TRANSPORT_ERROR_LABELS[code]}"
    return "伺服器回報未識別的傳輸錯誤；請確認 Client／Backend 版本。"


RECEIVE_LABELS = {
    ReceiveStatus.DELIVERED: "已驗證／已解密（本次記憶體）", ReceiveStatus.DUPLICATE: "重複訊息已略過",
    ReceiveStatus.PENDING_SAVE_FAILED: "密文保存失敗，可重試接收", ReceiveStatus.STATE_SAVE_FAILED: "狀態保存失敗，可重試保存",
    ReceiveStatus.RECOVERY_REQUIRED: "需要恢復處理；不會重複即時解密", ReceiveStatus.MISSING_KEYS: "缺少可用金鑰",
    ReceiveStatus.REJECTED: "驗證失敗／未交付", ReceiveStatus.REPLAY_REJECTED: "重放已拒絕／未交付",
    ReceiveStatus.DELIVERY_UNCERTAIN: "明文交付結果不明", ReceiveStatus.BUFFER_FULL: "暫存已滿，密文等待處理",
    ReceiveStatus.CONFLICT: "訊息內容有衝突", ReceiveStatus.INVALID: "訊息格式無效／未交付",
}
OUTBOX_LABELS = {"pending": "待送出", "sending": "等待伺服器確認", "unknown": "結果不明",
                 "stored": "伺服器已儲存（非已讀）", "failed": "送出失敗", "cancelled": "已取消"}


@dataclass(frozen=True, slots=True, repr=False)
class UiChatReply:
    epoch: int
    value: object
    notice: object = None
    context: object = None
    runtime_id: str | None = None
    selection_epoch: int | None = None


class ChatState:
    def __init__(self):
        self.reset()

    def reset(self, runtime_id=None):
        self.runtime_id = runtime_id
        self.sessions = {}
        self.receive_status = OrderedDict()
        self.outbox = {}
        self.send_notices = OrderedDict()
        self.text = OrderedDict()
        self.text_peers = {}
        self.denied_peers, self.denied_sessions = set(), set()

    def bind(self, runtime_id):
        changed = self.runtime_id != runtime_id
        if changed:
            self.reset(runtime_id)
        return changed

    def remember(self, identifier, text, *, peer=None):
        self.text.pop(identifier, None)
        self.text_peers.pop(identifier, None)
        if peer in self.denied_peers:
            return
        cost = len(text.encode("utf-8", errors="replace"))
        if cost > 2 * 1024 * 1024:
            return
        while self.text and (len(self.text) >= 64 or sum(len(value.encode("utf-8", errors="replace"))
                                                      for value in self.text.values()) + cost > 2 * 1024 * 1024):
            oldest, _ = self.text.popitem(last=False)
            self.text_peers.pop(oldest, None)
        self.text[identifier] = text
        if peer is not None:
            self.text_peers[identifier] = peer

    def forget_peer(self, user, device):
        peer = user, device
        self.denied_peers.add(peer)
        for identifier, notice in tuple(self.send_notices.items()):
            if (notice.peer_id, notice.recipient_device_id) == peer:
                self.send_notices.pop(identifier, None)
        for sid, item in tuple(self.sessions.items()):
            if (item.peer_user_id, item.peer_device_id) == peer:
                self.denied_sessions.add(sid)
                self.sessions.pop(sid, None)
        for identifier, target in tuple(self.text_peers.items()):
            if target == peer:
                self.text.pop(identifier, None)
                self.text_peers.pop(identifier, None)

    def apply(self, event):
        if isinstance(event, OutboxNotice):
            if self._notice_current(event):
                self.send_notices[event.local_id] = event
                while len(self.send_notices) > 64:
                    self.send_notices.popitem(last=False)
        if isinstance(event, HandshakeProgress):
            if (event.session.peer_user_id, event.session.peer_device_id) not in self.denied_peers:
                self.sessions[event.session.session_id] = event.session
        if isinstance(event, PlaintextReceived):
            self.remember(event.unsigned_server_id, event.plaintext.decode("utf-8", errors="replace"),
                          peer=(event.header.sender_id, event.header.sender_device_id))

    def _notice_current(self, notice):
        row = self.outbox.get(notice.local_id)
        return (row is not None and (notice.peer_id, notice.recipient_device_id) not in self.denied_peers
                and row.state in ("sending", "unknown")
                and (row.peer_id, row.recipient_device_id, row.session_id, row.attempts)
                == (notice.peer_id, notice.recipient_device_id, notice.session_id, notice.attempt_count))

    def prune_notices(self):
        for identifier, notice in tuple(self.send_notices.items()):
            if not self._notice_current(notice):
                self.send_notices.pop(identifier, None)

    def receive(self, message_id, status):
        if message_id is not None:
            self.receive_status[message_id] = status
            while len(self.receive_status) > 256:
                self.receive_status.popitem(last=False)

    def active_session(self, peer_id, device_id):
        return next((session for session in reversed(tuple(self.sessions.values()))
                     if session.state == "active" and (session.peer_user_id, session.peer_device_id) == (peer_id, device_id)), None)
