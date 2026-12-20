"""Small presentation state: fixed labels and bounded, memory-only text."""

from collections import OrderedDict
from dataclasses import dataclass

from client.application.handshake_events import HandshakeFailure
from client.application.lifecycle import LifecycleStatus
from client.application.messaging_events import HandshakeProgress, PlaintextReceived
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
}
HANDSHAKE_LABELS = {
    HandshakeFailure.UNTRUSTED: "裝置信任尚未確認，已停止協商。",
    HandshakeFailure.KEY_MISMATCH: "裝置公鑰不符，已停止協商。",
    HandshakeFailure.PEER_UNAVAILABLE: "對方裝置可能離線；此提示不代表已撤銷。",
    HandshakeFailure.TIMEOUT: "安全會話協商逾時，請重新協商。",
    HandshakeFailure.SEND_FAILED: "封包送出結果不明，原會話已停止使用。",
    HandshakeFailure.TRUST_CHANGED: "裝置信任已改變，請重新確認。",
    HandshakeFailure.PROTOCOL_FAILED: "安全驗證失敗，訊息未交付。",
}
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


class ChatState:
    def __init__(self):
        self.reset()

    def reset(self, runtime_id=None):
        self.runtime_id = runtime_id
        self.sessions = {}
        self.receive_status = OrderedDict()
        self.outbox = {}
        self.text = OrderedDict()

    def bind(self, runtime_id):
        changed = self.runtime_id != runtime_id
        if changed:
            self.reset(runtime_id)
        return changed

    def remember(self, identifier, text):
        self.text.pop(identifier, None)
        cost = len(text.encode("utf-8", errors="replace"))
        if cost > 2 * 1024 * 1024:
            return
        while self.text and (len(self.text) >= 64 or sum(len(value.encode("utf-8", errors="replace"))
                                                      for value in self.text.values()) + cost > 2 * 1024 * 1024):
            self.text.popitem(last=False)
        self.text[identifier] = text

    def apply(self, event):
        if isinstance(event, HandshakeProgress):
            self.sessions[event.session.session_id] = event.session
        if isinstance(event, PlaintextReceived):
            self.remember(event.unsigned_server_id, event.plaintext.decode("utf-8", errors="replace"))

    def receive(self, message_id, status):
        if message_id is not None:
            self.receive_status[message_id] = status
            while len(self.receive_status) > 256:
                self.receive_status.popitem(last=False)

    def active_session(self, peer_id, device_id):
        return next((session for session in reversed(tuple(self.sessions.values()))
                     if session.state == "active" and (session.peer_user_id, session.peer_device_id) == (peer_id, device_id)), None)
