import asyncio
import unittest
from email.message import Message

from client.application.context import LoginContext
from client.domain.context import AccountScope
from client.transport.websocket_backend import WebSocketFailure, translate
from client.transport.websocket_client import WebSocketTransport
from tests.client.test_auth import settings
from tests.client.test_messages import ALICE
from tests.client.test_schema_v2 import DEVICE, SERVER
from tests.client.test_websocket_client import Connector, FakeSocket
from tests.client import test_websocket_backend as backend_fixtures


class WebSocketRateTests(unittest.IsolatedAsyncioTestCase):
    async def test_http_429_delay_is_observed_before_bounded_connection_retry(self):
        error = backend_fixtures.InvalidStatus(429)
        error.response.headers = Message()
        error.response.headers['Retry-After'] = '1'
        failure = translate(error, backend_fixtures.EXCEPTIONS)
        self.assertEqual((failure.http_status, failure.retry_after, failure.retryable), (429, 1, True))
        socket = FakeSocket()
        connector = Connector(failure, socket)
        transport = WebSocketTransport(settings(), connector=connector, retry_delays=(.001,))
        context = LoginContext(AccountScope(SERVER, ALICE), 'opaque-token', device_id=DEVICE)
        try:
            connecting = asyncio.create_task(transport.connect(context))
            while not connector.calls:
                await asyncio.sleep(0)
            await asyncio.sleep(.05)
            self.assertEqual(len(connector.calls), 1)
            await asyncio.wait_for(connecting, 2)
            self.assertEqual(len(connector.calls), 2)
            self.assertEqual(socket.sent, [])
        finally:
            await transport.close()

    async def test_explicit_stop_cancels_long_backoff_without_more_connections(self):
        failure = WebSocketFailure('handshake_rejected', http_status=429, retryable=True, retry_after=60)
        connector = Connector(failure, FakeSocket())
        transport = WebSocketTransport(settings(), connector=connector, retry_delays=(.001,))
        context = LoginContext(AccountScope(SERVER, ALICE), 'opaque-token', device_id=DEVICE)
        connecting = asyncio.create_task(transport.connect(context))
        try:
            while not connector.calls:
                await asyncio.sleep(0)
            await asyncio.wait_for(transport.close(), 1)
            result = (await asyncio.gather(connecting, return_exceptions=True))[0]
            self.assertIsInstance(result, (WebSocketFailure, asyncio.CancelledError))
            self.assertEqual(len(connector.calls), 1)
        finally:
            await transport.close()
