"""One background asyncio loop; the Tk thread only submits and drains replies."""

import asyncio
import concurrent.futures
import queue
import threading
from dataclasses import dataclass

from client.application.auth import AuthenticationRequired, AuthProtocolError, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.directory import DirectoryProtocolError
from client.application.handshakes import HandshakeError
from client.application.recent_history import RecentHistoryProtocolError
from client.application.trust import TrustActionError
from client.application.revocations import RevocationError
from client.application.revocation_policy import RevocationBlocked
from client.application.safety import SafetyBlocked
from client.storage.revocations import DeliveryBlocked
from client.config import ConfigurationError
from client.integrations.device_runtime import DeviceCleanupError, DeviceEndpointError
from client.storage.migrations import LocalDatabaseError
from client.storage.queries import QueryValidationError
from client.transport.http_client import HttpRequestError, HttpResponseError, HttpTransportError


@dataclass(frozen=True, slots=True)
class Notice:
    text: str
    login_required: bool = False


def error_notice(error: Exception) -> Notice:
    """Map errors to fixed display text; never echo credentials or remote input."""
    if isinstance(error, SafetyBlocked):
        from client.ui.safety_state import LABELS
        return Notice(LABELS[error.state])
    if isinstance(error, (RevocationBlocked, DeliveryBlocked)):
        return Notice("本機安全決定已禁止此裝置或舊封包通訊；不會自動重送或恢復。")
    if isinstance(error, RevocationError):
        return Notice("撤銷尚未完成；請確認原裝置、解鎖與本機紀錄後重試，不會自動恢復通訊。")
    if isinstance(error, TrustActionError):
        return Notice({"stale": "裝置或信任狀態已改變，請重新查詢並核對兩個指紋。",
                       "evidence": "未完成獨立雙指紋核對，或核對值不符；尚未核准。",
                       "unavailable": "信任資料或本機身分無法使用；請解鎖並重新檢查，不會重建舊決定。"}.get(error.kind,
                       "信任操作未完成，請重新檢查。"))
    if isinstance(error, DeviceCleanupError):
        return Notice("舊安全資源尚未完成清理，請先停止連線或關閉程式。")
    if isinstance(error, DeviceEndpointError):
        return Notice("此伺服器尚未設定裝置認證，請使用對應的伺服器設定重新啟動。")
    if isinstance(error, AuthenticationRequired):
        return Notice("登入已失效，請重新登入。", True)
    if isinstance(error, HttpResponseError):
        if error.status_code == 429:
            wait = f"請至少等待 {error.retry_after} 秒後手動重試" if error.retry_after is not None else "請稍後手動重試"
            return Notice("伺服器限制請求頻率；" + wait + "。不會自動重新送出帳密或訊息。")
        return Notice({
            401: "帳號或密碼錯誤，請重新輸入。", 403: "目前帳號沒有此操作的權限。",
            404: "找不到指定資料。", 409: "此帳號已存在。", 422: "請檢查帳號、密碼與欄位格式。",
        }.get(error.status_code, "伺服器目前無法完成操作，請稍後重試。"))
    if isinstance(error, HttpTransportError):
        return Notice("連線逾時，請稍後重試。" if error.kind == "timeout" else "無法取得伺服器回應，請檢查連線。")
    if isinstance(error, ConfigurationError):
        return Notice("伺服器網址格式不正確，請輸入完整的 HTTP 或 HTTPS 網址。")
    if isinstance(error, HandshakeError):
        from client.ui.chat_state import HANDSHAKE_LABELS
        return Notice(HANDSHAKE_LABELS.get(error.reason, "安全會話尚未就緒，請確認身分或重新協商。"))
    if isinstance(error, (ApplicationContractError, HttpRequestError)):
        return Notice("請檢查輸入的帳號、密碼或識別碼。")
    if isinstance(error, LocalDatabaseError):
        return Notice("無法讀寫本地資料，請確認資料目錄可用。")
    if isinstance(error, QueryValidationError):
        return Notice("歷史位置已失效，請重新整理。")
    if isinstance(error, (AuthProtocolError, DirectoryProtocolError, RecentHistoryProtocolError)):
        return Notice("伺服器回傳的資料不一致，請稍後重試。")
    return Notice("操作失敗，請稍後再試。")


@dataclass(frozen=True, slots=True, repr=False)
class Reply:
    channel: str
    value: object = None
    notice: Notice | None = None
    discarded: bool = False


class AsyncWorker:
    """Generation changes discard even replies that were queued before logout.

    Each channel also has a revision: a late search or history page cannot replace
    a more recent selection. No Tk object is used by the worker thread.
    """

    def __init__(self, application_factory):
        self._factory = application_factory
        self._loop = asyncio.new_event_loop()
        self._lock = threading.Lock()
        self._queue = queue.SimpleQueue()
        self._epoch = 0
        self._revisions = {}
        self._jobs = {}
        self._closed = False
        self._ready = threading.Event()
        self._startup_error = False
        self._shutdown_error = False
        self._thread = threading.Thread(target=self._run, name="client-ui-worker", daemon=True)
        self._thread.start()
        if not self._ready.wait(5) or self._startup_error:
            raise RuntimeError("Client worker could not start")

    def _run(self):
        asyncio.set_event_loop(self._loop)
        try:
            self._application = self._factory()
        except Exception:
            self._startup_error = True
        finally:
            self._ready.set()
        try:
            if not self._startup_error:
                self._loop.run_forever()
        finally:
            pending = asyncio.all_tasks(self._loop)
            for task in pending:
                task.cancel()
            if pending:
                self._loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            self._loop.run_until_complete(self._loop.shutdown_asyncgens())
            self._loop.run_until_complete(self._loop.shutdown_default_executor())
            self._loop.close()

    def reset(self):
        with self._lock:
            self._epoch += 1
            self._revisions.clear()
            jobs = tuple(self._jobs.values())
            self._jobs.clear()
        for future in jobs:
            future.cancel()

    def submit(self, channel, operation, *, report_discard=False):
        with self._lock:
            if self._closed:
                return
            epoch = self._epoch
            revision = self._revisions.get(channel, 0) + 1
            self._revisions[channel] = revision
            old = self._jobs.get(channel)
        if old is not None:
            old.cancel()

        async def invoke():
            return await operation(self._application)

        future = asyncio.run_coroutine_threadsafe(invoke(), self._loop)
        with self._lock:
            self._jobs[channel] = future

        def completed(done):
            try:
                reply = Reply(channel, done.result())
            except (concurrent.futures.CancelledError, StaleOperationError):
                if not report_discard:
                    return
                reply = Reply(channel, discarded=True)
            except Exception as error:
                reply = Reply(channel, notice=error_notice(error))
            with self._lock:
                if self._jobs.get(channel) is done:
                    self._jobs.pop(channel)
                if not self._closed:
                    self._queue.put((epoch, revision, reply))

        future.add_done_callback(completed)

    def drain(self):
        replies = []
        while True:
            try:
                epoch, revision, reply = self._queue.get_nowait()
            except queue.Empty:
                break
            with self._lock:
                if not self._closed and epoch == self._epoch and revision == self._revisions.get(reply.channel):
                    replies.append(reply)
        return replies

    def cancel_channels(self, prefix):
        """Retire one group of operations without cancelling directory reads."""
        with self._lock:
            channels = {channel for channel in (*self._jobs, *self._revisions) if channel.startswith(prefix)}
            jobs = []
            for channel in channels:
                self._revisions[channel] = self._revisions.get(channel, 0) + 1
                job = self._jobs.pop(channel, None)
                if job is not None:
                    jobs.append(job)
        for job in jobs:
            job.cancel()

    def close(self):
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self.reset()

        async def shutdown():
            try:
                close = getattr(self._application, "close", None)
                if callable(close):
                    await close()
                else:
                    await self._application.logout()
            except BaseException:
                self._shutdown_error = True
            finally:
                self._loop.call_soon(self._loop.stop)

        asyncio.run_coroutine_threadsafe(shutdown(), self._loop)

    def join(self, timeout=15):
        """Only use after destroying the window; never wait on the UI event loop."""
        self._thread.join(timeout)
        return not self._thread.is_alive() and not self._shutdown_error
