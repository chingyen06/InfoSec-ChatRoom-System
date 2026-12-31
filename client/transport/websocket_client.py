"""Raw-frame transport with one reader, serialized writes and bounded reconnects.

No JSON interpretation, cryptography, replay checks, message persistence or send
replay occurs here. A successful send only means the socket accepted the write.
Each explicit connect gets a finite reconnect budget, including socket flapping;
after exhaustion the application must explicitly connect again. UI/Auth ownership
must call close() at logout; M2-10 and later provide that integration.
"""

from __future__ import annotations

import asyncio
import math
from dataclasses import dataclass, field
from urllib.parse import urlencode, urlsplit, urlunsplit

from client.application.context import ApplicationContractError, LoginContext
from client.application.events import ConnectionChanged, ConnectionState, FailureCode, OperationFailed, FrameReceived
from client.config import validate_transport_urls
from client.domain.context import AccountScope
from client.transport.websocket_backend import WebSocketFailure, connect_websocket

MAX_FRAME_CHARS = 131072


@dataclass(repr=False)
class _Run:
    context: LoginContext
    queue: asyncio.Queue
    ready: asyncio.Event = field(default_factory=asyncio.Event)
    available: asyncio.Event = field(default_factory=asyncio.Event)
    ended: asyncio.Event = field(default_factory=asyncio.Event)
    stop: asyncio.Event = field(default_factory=asyncio.Event)
    socket: object = None
    task: asyncio.Task | None = None
    failure: WebSocketFailure | None = None
    send_failure: WebSocketFailure | None = None
    state: ConnectionState | None = None


def _positive(value):
    try:
        return type(value) in (int, float) and math.isfinite(value) and value > 0
    except OverflowError:
        return False


class WebSocketTransport:
    def __init__(
        self, settings, *, event_sink=None, connector=connect_websocket,
        retry_delays=(.25, .5, 1, 2), open_timeout=10, send_timeout=10, close_timeout=5, queue_size=64,
    ):
        try:
            delays = tuple(retry_delays)
        except TypeError:
            raise ApplicationContractError("WebSocket retry delays must be a finite sequence") from None
        if (not all(_positive(value) for value in (open_timeout, send_timeout, close_timeout))
                or len(delays) > 10 or any(not _positive(value) or value > 60 for value in delays)
                or type(queue_size) is not int or not 1 <= queue_size <= 1024):
            raise ApplicationContractError("WebSocket limits must be positive and bounded")
        self._settings, self._sink, self._connector = settings, event_sink, connector
        self._delays = delays
        self._open_timeout, self._send_timeout, self._close_timeout = open_timeout, send_timeout, close_timeout
        self._device_setup_timeout = getattr(settings, "device_setup_timeout", None)
        self._retiring = set()
        self._queue_size = queue_size
        self._run = None
        self._lifecycle = asyncio.Lock()
        self._send_lock = asyncio.Lock()
        self._receive_lock = asyncio.Lock()
        self.frame_observer = None

    def _failure(self, run, failure):
        return WebSocketFailure(failure.kind, context=run.context.stamp, close_code=failure.close_code,
                                http_status=failure.http_status, retryable=failure.retryable, retry_after=failure.retry_after)

    def _state(self, run, state):
        if run.state != state:
            run.state = state
            if self._sink is not None:
                self._sink.publish(ConnectionChanged(run.context.stamp, state))

    def _failed(self, run, failure):
        if self._sink is not None:
            code = {"authentication_required": FailureCode.AUTHENTICATION_REQUIRED,
                    "device_unavailable": FailureCode.IDENTITY_UNAVAILABLE,
                    "device_authentication_failed": FailureCode.DEVICE_AUTHENTICATION_FAILED,
                    "device_authentication_timeout": FailureCode.DEVICE_AUTHENTICATION_TIMEOUT,
                    }.get(failure.kind, FailureCode.CONNECTION_FAILED)
            self._sink.publish(OperationFailed(run.context.stamp, code))

    def _active(self, run):
        return self._run is run and not run.stop.is_set()

    def _url(self, context):
        if type(context) is not LoginContext:
            raise ApplicationContractError("WebSocket requires a LoginContext")
        validate_transport_urls(self._settings.rest_url, self._settings.ws_url)
        if AccountScope(self._settings.rest_url, context.scope.account_id) != context.scope:
            raise ApplicationContractError("WebSocket settings must match the login server")
        parts, rest = urlsplit(self._settings.ws_url), urlsplit(self._settings.rest_url)
        ws_origin = urlunsplit(({"ws": "http", "wss": "https"}[parts.scheme], parts.netloc, rest.path, "", ""))
        if AccountScope(ws_origin, context.scope.account_id) != context.scope:
            raise ApplicationContractError("WebSocket endpoint must share the authenticated server origin")
        query = {"token": context.access_token}
        if context.device_id is not None:
            query["device_id"] = context.device_id
        return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), ""))

    async def connect(self, context):
        self._url(context)  # Validate before invalidating a currently working login.
        async with self._lifecycle:
            await self._close_current()
            await self._drain_retiring()
            run = _Run(context, asyncio.Queue(self._queue_size))
            self._run = run
            run.task = asyncio.create_task(self._pump(run))
            run.task.add_done_callback(self._finished)
        try:
            await run.ready.wait()
        except asyncio.CancelledError:
            try:
                async with self._lifecycle:
                    if self._run is run:
                        await self._close_current()
            except WebSocketFailure as error:
                if error.kind != "close_pending":
                    raise
            raise
        if run.stop.is_set() or self._run is not run:
            raise self._failure(run, WebSocketFailure("closed"))
        if run.ended.is_set():
            raise self._failure(run, run.failure or WebSocketFailure("closed"))

    @staticmethod
    def _finished(task):
        if not task.cancelled():
            task.exception()

    async def _safe_close(self, socket):
        if socket is not None:
            try:
                await asyncio.wait_for(socket.close(), self._close_timeout)
            except (Exception, asyncio.CancelledError):
                pass

    async def _pump(self, run):
        retries = 0
        authoritative_reported = False
        try:
            while self._active(run):
                self._state(run, ConnectionState.CONNECTING)
                failure = WebSocketFailure("network", retryable=True)
                socket = None
                setup_complete = False
                try:
                    socket = await asyncio.wait_for(self._connector(
                        self._url(run.context), open_timeout=self._open_timeout, close_timeout=self._close_timeout,
                    ), self._device_setup_timeout or self._open_timeout)
                    if not self._active(run):
                        break
                    setup_complete = True
                    run.socket = socket
                    self._state(run, ConnectionState.CONNECTED)
                    run.ready.set()
                    while self._active(run):
                        raw = await socket.recv()
                        if not self._active(run):
                            break
                        if type(raw) not in (str, bytes):
                            raise WebSocketFailure("protocol")
                        if len(raw) > MAX_FRAME_CHARS:
                            raise WebSocketFailure("frame_too_large")
                        if self.frame_observer is not None and self.frame_observer(raw):
                            continue
                        await run.queue.put(FrameReceived(run.context.stamp, raw))
                        run.available.set()
                except WebSocketFailure as error:
                    failure = (WebSocketFailure("device_authentication_failed")
                               if self._device_setup_timeout is not None and not setup_complete and error.kind == "protocol"
                               else error)
                except TimeoutError:
                    failure = (WebSocketFailure("device_authentication_timeout") if self._device_setup_timeout is not None
                               and not setup_complete else WebSocketFailure("timeout", retryable=True))
                except OSError:
                    failure = WebSocketFailure("network", retryable=True)
                except asyncio.CancelledError:
                    raise
                except Exception:
                    failure = WebSocketFailure("device_authentication_failed" if self._device_setup_timeout is not None
                                               and not setup_complete else "protocol")
                finally:
                    run.socket = None
                    # Lifecycle owners retire this connection on DISCONNECTED.
                    # Publish authoritative close codes first, before cleanup
                    # yields or that retirement can discard their old stamp.
                    if not run.stop.is_set() and failure.kind in ("authentication_required", "device_unavailable"):
                        run.failure = failure
                        self._failed(run, failure)
                        authoritative_reported = True
                    await self._safe_close(socket)
                    self._state(run, ConnectionState.DISCONNECTED)
                if not self._active(run):
                    break
                # A concurrent failed write must never turn an authoritative
                # auth/device/policy rejection into a retryable network error.
                if (run.send_failure is not None and
                        (failure.retryable or (failure.kind == "closed" and failure.close_code == 1000))):
                    failure = run.send_failure
                run.send_failure = None
                if not failure.retryable:
                    run.failure = failure
                    break
                if retries >= len(self._delays):
                    run.failure = WebSocketFailure("retries_exhausted", close_code=failure.close_code,
                                                   http_status=failure.http_status, retry_after=failure.retry_after)
                    break
                await asyncio.sleep(max(self._delays[retries], failure.retry_after or 0))
                retries += 1
        finally:
            run.ended.set()
            run.ready.set()
            if (not authoritative_reported and not run.stop.is_set() and run.failure is not None
                    and not (run.failure.kind == "closed" and run.failure.close_code == 1000)):
                self._failed(run, run.failure)

    async def send_frame(self, raw_frame):
        if type(raw_frame) is not str:
            raise ApplicationContractError("Outgoing WebSocket frame must be text")
        if len(raw_frame) > MAX_FRAME_CHARS:
            raise WebSocketFailure("frame_too_large")
        run = self._run
        if run is None:
            raise WebSocketFailure("not_connected")
        socket = run.socket
        async with self._send_lock:
            if not self._active(run) or socket is None or run.socket is not socket:
                raise self._failure(run, WebSocketFailure("not_connected"))
            try:
                await asyncio.wait_for(socket.send(raw_frame), self._send_timeout)
            except (Exception, asyncio.CancelledError) as error:
                failure = error if isinstance(error, WebSocketFailure) else WebSocketFailure("network", retryable=True)
                run.send_failure = failure
                self._failed(run, WebSocketFailure("send_unknown"))
                await self._safe_close(socket)
                if isinstance(error, asyncio.CancelledError):
                    raise
                raise self._failure(run, WebSocketFailure("send_unknown", close_code=failure.close_code, http_status=failure.http_status)) from None

    async def receive_frame(self):
        run = self._run
        if run is None:
            raise WebSocketFailure("not_connected")
        async with self._receive_lock:
            if run.stop.is_set():
                raise self._failure(run, WebSocketFailure("closed"))
            if not run.queue.empty():
                return run.queue.get_nowait()
            if run.ended.is_set():
                raise self._failure(run, run.failure or WebSocketFailure("closed"))
            # Wait for notification rather than dequeuing in a child task: a
            # caller cancelled at arrival must leave the frame for its successor.
            run.available.clear()
            available = asyncio.create_task(run.available.wait())
            ended = asyncio.create_task(run.ended.wait())
            try:
                await asyncio.wait({available, ended}, return_when=asyncio.FIRST_COMPLETED)
            finally:
                available.cancel()
                ended.cancel()
                await asyncio.gather(available, ended, return_exceptions=True)
            # No suspension after consuming a frame: cancellation during waiter
            # cleanup must leave ownership of that frame in the queue.
            if run.stop.is_set():
                raise self._failure(run, WebSocketFailure("closed"))
            if not run.queue.empty():
                return run.queue.get_nowait()
            raise self._failure(run, run.failure or WebSocketFailure("closed"))

    async def _close_current(self):
        run, self._run = self._run, None
        if run is None:
            return
        run.stop.set()
        run.ended.set()
        run.ready.set()
        while not run.queue.empty():
            run.queue.get_nowait()
        self._state(run, ConnectionState.DISCONNECTED)
        if run.task is not None:
            run.task.cancel()
            done, pending = await asyncio.wait({run.task}, timeout=self._close_timeout)
            if pending:
                self._retiring.add(run.task)
                run.task.add_done_callback(self._retiring.discard)
                if self._device_setup_timeout is not None:
                    raise WebSocketFailure("close_pending", context=run.context.stamp)

    async def _drain_retiring(self):
        if self._device_setup_timeout is not None and self._retiring:
            done, pending = await asyncio.wait(tuple(self._retiring), timeout=self._close_timeout)
            self._retiring.difference_update(done)
            if pending:
                raise WebSocketFailure("close_pending")

    async def close(self):
        async with self._lifecycle:
            await self._close_current()
            await self._drain_retiring()
