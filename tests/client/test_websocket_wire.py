"""Real loopback WebSocket tests, mandatory in the project container runner."""

import asyncio
import logging
import tempfile
import unittest
from http import HTTPStatus
from urllib.parse import parse_qs, urlsplit

from client.application.context import LoginContext
from client.application.events import ConnectionChanged, ConnectionState, FailureCode, OperationFailed
from client.config import ClientSettings
from client.domain.context import AccountScope
from client.transport.websocket_backend import WebSocketFailure
from client.transport.websocket_client import WebSocketTransport
from tests.client.test_messages import ALICE
from tests.client.test_schema_v2 import DEVICE

try:
    from websockets.asyncio.server import serve
except ImportError:
    serve = None


@unittest.skipIf(serve is None, "Install Member 2 dependencies; container acceptance requires these tests")
class WebSocketWireTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.servers = []
        self.transports = []
        self.logger = logging.Logger("tests.client.websocket.wire", level=logging.CRITICAL + 1)
        self.logger.addHandler(logging.NullHandler())
        self.logger.propagate = False

    async def asyncTearDown(self):
        for transport in self.transports:
            await transport.close()
        for server in self.servers:
            server.close()
            await server.wait_closed()

    async def server(self, handler, **options):
        server = await serve(handler, "127.0.0.1", 0, logger=self.logger, **options)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    def transport(self, port):
        rest_url = f"http://127.0.0.1:{port}/api"
        settings = ClientSettings.from_env({}, rest_url=rest_url, data_dir=tempfile.gettempdir())
        context = LoginContext(AccountScope(rest_url, ALICE), "wire-test-token+/?&", device_id=DEVICE)
        transport = WebSocketTransport(settings, retry_delays=(.01, .02), open_timeout=2, close_timeout=1)
        self.transports.append(transport)
        return transport, context

    async def test_real_socket_preserves_raw_unicode_and_authenticated_query(self):
        request_path = []

        async def echo(socket):
            request_path.append(socket.request.path)
            await socket.send(await socket.recv())
            await socket.wait_closed()

        transport, context = self.transport(await self.server(echo))
        await transport.connect(context)
        raw = ' {"v":1,"opaque":"測試","sequence":18446744073709551615} '
        await transport.send_frame(raw)
        result = await asyncio.wait_for(transport.receive_frame(), 2)
        self.assertEqual((result.raw_frame, result.context), (raw, context.stamp))
        parts = urlsplit(request_path[0])
        self.assertEqual(parts.path, "/api/ws")
        self.assertEqual(parse_qs(parts.query), {"token": [context.access_token], "device_id": [DEVICE]})

    async def test_authoritative_close_is_published_before_disconnect_retires_its_owner(self):
        for code, expected in ((4401, FailureCode.AUTHENTICATION_REQUIRED), (4403, FailureCode.IDENTITY_UNAVAILABLE)):
            with self.subTest(code=code):
                release = asyncio.Event()
                async def handler(socket):
                    await release.wait()
                    await socket.close(code=code)

                class RetiringSink:
                    def __init__(self):
                        self.events, self.active = [], True

                    def publish(self, event):
                        if self.active:
                            self.events.append(event)
                        if isinstance(event, ConnectionChanged) and event.state == ConnectionState.DISCONNECTED:
                            self.active = False

                transport, context = self.transport(await self.server(handler))
                sink = RetiringSink()
                transport._sink = sink
                await transport.connect(context)
                release.set()
                with self.assertRaises(WebSocketFailure):
                    await asyncio.wait_for(transport.receive_frame(), 2)
                failures = [event for event in sink.events if isinstance(event, OperationFailed)]
                self.assertEqual([event.code for event in failures], [expected])
                self.assertEqual(failures[0].context, context.stamp)

    async def test_real_close_frames_4401_and_4403_are_terminal(self):
        for code, kind in ((4401, "authentication_required"), (4403, "device_unavailable")):
            with self.subTest(code=code):
                gate = asyncio.Event()
                attempts = []

                async def reject(socket):
                    attempts.append(True)
                    await gate.wait()
                    await socket.close(code=code, reason="untrusted remote reason")

                transport, context = self.transport(await self.server(reject))
                await transport.connect(context)
                gate.set()
                with self.assertRaises(WebSocketFailure) as caught:
                    await asyncio.wait_for(transport.receive_frame(), 2)
                self.assertEqual((caught.exception.kind, caught.exception.close_code), (kind, code))
                self.assertNotIn("untrusted", str(caught.exception))
                self.assertEqual(len(attempts), 1)

    async def test_real_http_handshake_denial_is_not_retried(self):
        attempts = []

        def deny(connection, request):
            attempts.append(True)
            return connection.respond(HTTPStatus.FORBIDDEN, "untrusted rejection body")

        async def should_not_connect(socket):
            self.fail("Denied handshake reached the WebSocket handler")

        transport, context = self.transport(await self.server(should_not_connect, process_request=deny))
        with self.assertRaises(WebSocketFailure) as caught:
            await transport.connect(context)
        self.assertEqual((caught.exception.kind, caught.exception.http_status), ("handshake_rejected", 403))
        self.assertNotIn("untrusted", str(caught.exception))
        self.assertEqual(len(attempts), 1)

    async def test_real_redirect_does_not_forward_token_to_another_endpoint(self):
        forwarded = []

        async def other(socket):
            forwarded.append(socket.request.path)

        other_port = await self.server(other)

        def redirect(connection, request):
            response = connection.respond(HTTPStatus.FOUND, "redirect")
            response.headers["Location"] = f"ws://127.0.0.1:{other_port}/other"
            return response

        transport, context = self.transport(await self.server(other, process_request=redirect))
        with self.assertRaises(WebSocketFailure) as caught:
            await transport.connect(context)
        self.assertEqual(caught.exception.http_status, 302)
        self.assertEqual(forwarded, [])

    async def test_real_transient_disconnect_reconnects_with_a_finite_budget(self):
        gate = asyncio.Event()
        attempts = []

        async def handler(socket):
            attempts.append(True)
            if len(attempts) == 1:
                await gate.wait()
                await socket.close(code=1013)
            else:
                await socket.send("after-real-reconnect")
                await socket.wait_closed()

        transport, context = self.transport(await self.server(handler))
        await transport.connect(context)
        gate.set()
        self.assertEqual((await asyncio.wait_for(transport.receive_frame(), 2)).raw_frame, "after-real-reconnect")
        self.assertEqual(len(attempts), 2)


if __name__ == "__main__":
    unittest.main()
