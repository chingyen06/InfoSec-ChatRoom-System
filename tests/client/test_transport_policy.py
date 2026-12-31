"""Credential entry points must reject remote plaintext before calling injected I/O."""

import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from client.application.auth import AuthService
from client.application.context import LoginContext
from client.config import ConfigurationError
from client.domain.context import AccountScope
from client.transport.http_client import HttpClient
from client.transport.websocket_client import WebSocketTransport
from tests.client.test_auth import FakeRestClient, settings
from tests.client.test_messages import ALICE


def unsafe_settings():
    return SimpleNamespace(rest_url="http://server:8000", ws_url="ws://server:8000/ws")


class TransportPolicyTests(unittest.IsolatedAsyncioTestCase):
    async def test_direct_http_client_rejects_before_constructing_an_opener(self):
        with patch("client.transport.http_client.build_opener") as opener:
            with self.assertRaises(ConfigurationError):
                HttpClient(unsafe_settings())
            opener.assert_not_called()

    async def test_custom_http_opener_does_not_bypass_policy(self):
        opener = Mock()
        with self.assertRaises(ConfigurationError):
            HttpClient(unsafe_settings(), opener=opener)
        opener.open.assert_not_called()

    async def test_custom_auth_factory_cannot_receive_unsafe_settings(self):
        factory = Mock()
        with self.assertRaises(ConfigurationError):
            AuthService(unsafe_settings(), client_factory=factory)
        factory.assert_not_called()

    async def test_rejected_server_switch_preserves_login_and_never_calls_new_factory(self):
        rest = FakeRestClient()
        factory = Mock(return_value=rest)
        auth = AuthService(settings(), client_factory=factory)
        self.addCleanup(auth.logout)
        await auth.login("alice", "fixture-password")
        session, calls = auth.current_session, len(rest.calls)
        with self.assertRaises(ConfigurationError):
            auth.set_server(unsafe_settings())
        self.assertIs(auth.current_session, session)
        self.assertEqual(len(rest.calls), calls)
        factory.assert_called_once()

    async def test_custom_websocket_connector_cannot_receive_plaintext_token_url(self):
        profile, connector = unsafe_settings(), AsyncMock()
        transport = WebSocketTransport(profile, connector=connector)
        self.addAsyncCleanup(transport.close)
        context = LoginContext(AccountScope(profile.rest_url, ALICE), "private-token")
        with self.assertRaises(ConfigurationError):
            await transport.connect(context)
        connector.assert_not_called()


if __name__ == "__main__":
    unittest.main()
