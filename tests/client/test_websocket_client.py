import asyncio
import unittest
from dataclasses import replace
from urllib.parse import parse_qs, urlsplit

from client.application.context import ApplicationContractError, LoginContext
from client.application.events import ConnectionChanged, ConnectionState, FailureCode, OperationFailed
from client.application.ports import Transport
from client.domain.context import AccountScope
from client.transport.websocket_backend import WebSocketFailure, closed_failure
from client.transport.websocket_client import MAX_FRAME_CHARS, WebSocketTransport
from tests.client.test_auth import DelayedResponse, settings
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, SERVER


class FakeSocket:
    def __init__(self):
        self.incoming = asyncio.Queue()
        self.closed = asyncio.Event()
        self.send_started = asyncio.Event()
        self.send_gate = None
        self.send_error = None
        self.sent = []
        self.readers = self.writers = self.max_readers = self.max_writers = 0
        self.received = 0

    async def recv(self):
        self.readers += 1
        self.max_readers = max(self.readers, self.max_readers)
        try:
            value = await self.incoming.get()
            self.received += 1
            if isinstance(value, Exception):
                raise value
            return value
        finally:
            self.readers -= 1

    async def send(self, frame):
        self.writers += 1
        self.max_writers = max(self.writers, self.max_writers)
        self.sent.append(frame)
        self.send_started.set()
        try:
            if self.send_gate is not None:
                await self.send_gate.wait()
            await asyncio.sleep(0)
            if self.send_error is not None:
                raise self.send_error
        finally:
            self.writers -= 1

    async def close(self):
        if not self.closed.is_set():
            self.closed.set()
            self.incoming.put_nowait(closed_failure(1000))


class Connector:
    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    async def __call__(self, url, **options):
        self.calls.append((url, options))
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


class Sink:
    def __init__(self):
        self.events = []

    def publish(self, event):
        self.events.append(event)


class WebSocketTransportTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.context = LoginContext(AccountScope(SERVER, ALICE), "private-token+/?&", device_id=DEVICE)
        self.transports = []
        self.errors = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, error: self.errors.append(error))

    async def asyncTearDown(self):
        for transport in self.transports:
            await transport.close()
        await asyncio.sleep(0)
        self.assertEqual(self.errors, [])

    def transport(self, connector, **kwargs):
        transport = WebSocketTransport(settings(), connector=connector, retry_delays=(.001, .002), **kwargs)
        self.transports.append(transport)
        return transport

    async def test_configured_url_encodes_token_and_device_without_leaking_into_events(self):
        socket, sink = FakeSocket(), Sink()
        connector = Connector(socket)
        transport = self.transport(connector, event_sink=sink)
        await transport.connect(self.context)
        self.assertIsInstance(transport, Transport)
        url, options = connector.calls[0]
        parts = urlsplit(url)
        self.assertEqual((parts.scheme, parts.netloc, parts.path), ("wss", "chat.example.test", "/api/ws"))
        self.assertEqual(parse_qs(parts.query), {"token": [self.context.access_token], "device_id": [DEVICE]})
        self.assertEqual(options, {"open_timeout": 10, "close_timeout": 5})
        self.assertEqual([event.state for event in sink.events], [ConnectionState.CONNECTING, ConnectionState.CONNECTED])
        self.assertTrue(all(event.context == self.context.stamp for event in sink.events))
        self.assertNotIn("private", repr(transport) + str(sink.events))

    async def test_context_without_device_omits_device_query(self):
        connector = Connector(FakeSocket())
        transport = self.transport(connector)
        await transport.connect(replace(self.context, device_id=None))
        self.assertNotIn("device_id", parse_qs(urlsplit(connector.calls[0][0]).query))

    async def test_wrong_server_scope_or_cross_origin_endpoint_cannot_send_token(self):
        connector = Connector(FakeSocket())
        transport = self.transport(connector)
        wrong = replace(self.context, scope=AccountScope("https://other.example.test/api", ALICE))
        with self.assertRaises(ApplicationContractError):
            await transport.connect(wrong)
        cross_origin = WebSocketTransport(replace(settings(), ws_url="wss://other.example.test/ws"), connector=connector)
        self.transports.append(cross_origin)
        with self.assertRaises(ApplicationContractError):
            await cross_origin.connect(self.context)
        self.assertEqual(connector.calls, [])

    async def test_raw_frames_are_opaque_and_have_the_original_stamp(self):
        socket = FakeSocket()
        transport = self.transport(Connector(socket))
        await transport.connect(self.context)
        frames = [' {"v":1,"type":"error","code":"device_offline"} ', '{"duplicate":1,"duplicate":2,"number":1.5}', b"unverified-bytes"]
        for raw in frames:
            socket.incoming.put_nowait(raw)
        for raw in frames:
            result = await transport.receive_frame()
            self.assertEqual(result.raw_frame, raw)
            self.assertEqual(result.context, self.context.stamp)
        self.assertEqual(socket.max_readers, 1)

    async def test_writes_are_serialized_and_no_fields_are_added(self):
        socket = FakeSocket()
        transport = self.transport(Connector(socket))
        await transport.connect(self.context)
        raw = ' {"v":1,"type":"key_exchange","data":{}} '
        await asyncio.gather(*(transport.send_frame(raw + " " * index) for index in range(8)))
        self.assertEqual(socket.max_writers, 1)
        self.assertEqual(socket.sent, [raw + " " * index for index in range(8)])

    async def test_full_queue_applies_backpressure_without_dropping_messages(self):
        socket = FakeSocket()
        transport = self.transport(Connector(socket), queue_size=1)
        await transport.connect(self.context)
        for frame in ("first", "second", "third"):
            socket.incoming.put_nowait(frame)
        for _ in range(3):
            await asyncio.sleep(0)
        self.assertLessEqual(socket.received, 2)
        self.assertEqual([(await transport.receive_frame()).raw_frame for _ in range(3)], ["first", "second", "third"])

    async def test_transient_open_failure_retries_then_connects(self):
        connector = Connector(WebSocketFailure("network", retryable=True), FakeSocket())
        transport = self.transport(connector)
        await transport.connect(self.context)
        self.assertEqual(len(connector.calls), 2)
        self.assertEqual(connector.calls[0][0], connector.calls[1][0])

    async def test_reconnect_budget_is_finite_even_when_sockets_flap(self):
        sockets = [FakeSocket() for _ in range(3)]
        connector = Connector(*sockets)
        transport = self.transport(connector)
        await transport.connect(self.context)
        for index, socket in enumerate(sockets):
            socket.incoming.put_nowait(closed_failure(1006))
            if index < 2:
                for _ in range(100):
                    if len(connector.calls) > index + 1:
                        break
                    await asyncio.sleep(.001)
        with self.assertRaises(WebSocketFailure) as caught:
            await asyncio.wait_for(transport.receive_frame(), 1)
        self.assertEqual(caught.exception.kind, "retries_exhausted")
        self.assertEqual(len(connector.calls), 3)

    async def test_initial_exhaustion_preserves_safe_failure_context(self):
        connector = Connector(*(WebSocketFailure("network", retryable=True) for _ in range(3)))
        transport = self.transport(connector)
        with self.assertRaises(WebSocketFailure) as caught:
            await transport.connect(self.context)
        self.assertEqual(caught.exception.kind, "retries_exhausted")
        self.assertEqual(caught.exception.context, self.context.stamp)
        self.assertNotIn("private", str(caught.exception) + repr(caught.exception))

    async def test_4401_and_4403_are_terminal_and_emit_distinct_failures(self):
        for code, kind, expected in ((4401, "authentication_required", FailureCode.AUTHENTICATION_REQUIRED),
                                     (4403, "device_unavailable", FailureCode.IDENTITY_UNAVAILABLE)):
            with self.subTest(code=code):
                socket, sink = FakeSocket(), Sink()
                connector = Connector(socket)
                transport = self.transport(connector, event_sink=sink)
                await transport.connect(self.context)
                socket.incoming.put_nowait(closed_failure(code))
                with self.assertRaises(WebSocketFailure) as caught:
                    await transport.receive_frame()
                self.assertEqual((caught.exception.kind, caught.exception.close_code), (kind, code))
                self.assertEqual(len(connector.calls), 1)
                failure = [event for event in sink.events if isinstance(event, OperationFailed)][-1]
                self.assertEqual(failure.code, expected)
                self.assertEqual(failure.context, self.context.stamp)

    async def test_http_handshake_denials_stop_without_guessing_token_or_device_cause(self):
        for status in (401, 403, 404, 422, 302):
            with self.subTest(status=status):
                connector = Connector(WebSocketFailure("handshake_rejected", http_status=status))
                transport = self.transport(connector)
                with self.assertRaises(WebSocketFailure) as caught:
                    await transport.connect(self.context)
                self.assertEqual((caught.exception.kind, caught.exception.http_status), ("handshake_rejected", status))
                self.assertEqual(len(connector.calls), 1)

    async def test_normal_remote_close_does_not_reconnect(self):
        socket = FakeSocket()
        connector = Connector(socket)
        transport = self.transport(connector)
        await transport.connect(self.context)
        socket.incoming.put_nowait(closed_failure(1000))
        with self.assertRaises(WebSocketFailure) as caught:
            await transport.receive_frame()
        self.assertEqual(caught.exception.close_code, 1000)
        self.assertEqual(len(connector.calls), 1)

    async def test_failed_send_is_not_replayed_after_reconnection(self):
        first, second = FakeSocket(), FakeSocket()
        first.send_error = WebSocketFailure("network", retryable=True)
        connector = Connector(first, second)
        transport = self.transport(connector)
        await transport.connect(self.context)
        with self.assertRaises(WebSocketFailure) as caught:
            await transport.send_frame("prepared-original-frame")
        self.assertEqual(caught.exception.kind, "send_unknown")
        second.incoming.put_nowait("after-reconnect")
        self.assertEqual((await asyncio.wait_for(transport.receive_frame(), 1)).raw_frame, "after-reconnect")
        self.assertEqual(first.sent, ["prepared-original-frame"])
        self.assertEqual(second.sent, [])

    async def test_send_timeout_has_unknown_result_and_cleans_up_socket(self):
        socket = FakeSocket()
        socket.send_gate = asyncio.Event()
        transport = self.transport(Connector(socket, FakeSocket()), send_timeout=.01)
        await transport.connect(self.context)
        with self.assertRaises(WebSocketFailure) as caught:
            await transport.send_frame("prepared-frame")
        self.assertEqual(caught.exception.kind, "send_unknown")
        self.assertTrue(socket.closed.is_set())

    async def test_device_rejection_wins_over_a_concurrent_failed_send(self):
        class RejectedSocket(FakeSocket):
            async def close(self):
                if not self.closed.is_set():
                    self.closed.set()
                    self.incoming.put_nowait(closed_failure(4403))

        socket = RejectedSocket()
        socket.send_error = WebSocketFailure("network", retryable=True)
        connector = Connector(socket)
        transport = self.transport(connector)
        await transport.connect(self.context)
        with self.assertRaises(WebSocketFailure):
            await transport.send_frame("prepared-frame")
        with self.assertRaises(WebSocketFailure) as caught:
            await transport.receive_frame()
        self.assertEqual(caught.exception.kind, "device_unavailable")
        self.assertEqual(len(connector.calls), 1)

    async def test_close_wakes_pending_receiver_clears_queue_and_stops_reconnect(self):
        socket = FakeSocket()
        connector = Connector(socket)
        transport = self.transport(connector)
        await transport.connect(self.context)
        receive = asyncio.create_task(transport.receive_frame())
        await asyncio.sleep(0)
        await transport.close()
        with self.assertRaises(WebSocketFailure) as caught:
            await receive
        self.assertEqual(caught.exception.kind, "closed")
        self.assertEqual(caught.exception.context, self.context.stamp)
        self.assertTrue(socket.closed.is_set())
        self.assertEqual(len(connector.calls), 1)
        await transport.close()

    async def test_cancelled_consumer_does_not_cancel_the_single_reader(self):
        socket = FakeSocket()
        transport = self.transport(Connector(socket))
        await transport.connect(self.context)
        task = asyncio.create_task(transport.receive_frame())
        await asyncio.sleep(0)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task
        socket.incoming.put_nowait("next-frame")
        self.assertEqual((await transport.receive_frame()).raw_frame, "next-frame")
        self.assertEqual(socket.max_readers, 1)

    async def test_cancelled_receive_at_arrival_preserves_the_queued_frame(self):
        socket = FakeSocket()
        transport = self.transport(Connector(socket))
        await transport.connect(self.context)
        receive = asyncio.create_task(transport.receive_frame())
        await asyncio.sleep(0)
        socket.incoming.put_nowait("preserve-on-cancel")
        await asyncio.sleep(0)
        receive.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await receive
        result = await asyncio.wait_for(transport.receive_frame(), .5)
        self.assertEqual(result.raw_frame, "preserve-on-cancel")

    async def test_cancelled_send_has_no_automatic_frame_replay(self):
        socket, replacement = FakeSocket(), FakeSocket()
        socket.send_gate = asyncio.Event()
        transport = self.transport(Connector(socket, replacement))
        await transport.connect(self.context)
        send = asyncio.create_task(transport.send_frame("original-frame"))
        await asyncio.wait_for(socket.send_started.wait(), 1)
        send.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await send
        replacement.incoming.put_nowait("reconnected")
        await asyncio.wait_for(transport.receive_frame(), 1)
        self.assertEqual(replacement.sent, [])

    async def test_close_during_backoff_prevents_another_connection_attempt(self):
        failed = asyncio.Event()
        calls = []

        async def connector(url, **options):
            calls.append(url)
            failed.set()
            raise WebSocketFailure("network", retryable=True)

        transport = WebSocketTransport(settings(), connector=connector, retry_delays=(60,))
        self.transports.append(transport)
        task = asyncio.create_task(transport.connect(self.context))
        await asyncio.wait_for(failed.wait(), 1)
        await transport.close()
        with self.assertRaises(WebSocketFailure):
            await task
        self.assertEqual(len(calls), 1)

    async def test_open_timeout_and_cancelled_connect_are_bounded(self):
        async def connector(url, **options):
            await asyncio.Future()

        transport = WebSocketTransport(settings(), connector=connector, retry_delays=(), open_timeout=.01)
        self.transports.append(transport)
        with self.assertRaises(WebSocketFailure) as caught:
            await asyncio.wait_for(transport.connect(self.context), .5)
        self.assertEqual(caught.exception.kind, "retries_exhausted")
        task = asyncio.create_task(transport.connect(self.context))
        await asyncio.sleep(0)
        task.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await task

    async def test_old_connect_completion_cannot_replace_new_login(self):
        delayed = DelayedResponse()
        old_socket, current_socket = FakeSocket(), FakeSocket()
        calls = []

        async def connector(url, **kwargs):
            calls.append(url)
            return await delayed.wait(old_socket) if len(calls) == 1 else current_socket

        transport = self.transport(connector, close_timeout=.01)
        old = asyncio.create_task(transport.connect(self.context))
        try:
            await asyncio.wait_for(delayed.started.wait(), 1)
            await transport.close()
            with self.assertRaises(WebSocketFailure):
                await old
            current = LoginContext(AccountScope(SERVER, BOB), "new-token", device_id=DEVICE)
            await transport.connect(current)
        finally:
            delayed.release.set()
        await asyncio.wait_for(old_socket.closed.wait(), 1)
        current_socket.incoming.put_nowait("new-frame")
        self.assertEqual((await transport.receive_frame()).context, current.stamp)

    async def test_frame_limits_count_unicode_characters_and_no_json_is_rewritten(self):
        socket = FakeSocket()
        transport = self.transport(Connector(socket))
        await transport.connect(self.context)
        await transport.send_frame("測" * MAX_FRAME_CHARS)
        self.assertEqual(socket.sent, ["測" * MAX_FRAME_CHARS])
        with self.assertRaises(WebSocketFailure):
            await transport.send_frame("x" * (MAX_FRAME_CHARS + 1))
        with self.assertRaises(ApplicationContractError):
            await transport.send_frame(b"binary")
        socket.incoming.put_nowait("x" * (MAX_FRAME_CHARS + 1))
        with self.assertRaises(WebSocketFailure) as caught:
            await transport.receive_frame()
        self.assertEqual(caught.exception.kind, "frame_too_large")

    async def test_operations_before_connect_are_explicitly_rejected(self):
        transport = self.transport(Connector())
        for operation in (transport.receive_frame, lambda: transport.send_frame("frame")):
            with self.assertRaises(WebSocketFailure) as caught:
                await operation()
            self.assertEqual(caught.exception.kind, "not_connected")

    async def test_invalid_limits_are_rejected_before_io(self):
        for options in ({"send_timeout": 0}, {"queue_size": True}, {"open_timeout": float("nan")},
                        {"retry_delays": (100,)}, {"retry_delays": (1,) * 11}):
            with self.subTest(options=options), self.assertRaises(ApplicationContractError):
                WebSocketTransport(settings(), **options)


if __name__ == "__main__":
    unittest.main()
