import asyncio
import unittest
from email.message import Message

from client.application.auth import AuthService, AuthState
from client.config import ClientSettings
from client.transport.http_client import HttpClient, HttpResponseError
from client.transport.retry_after import retry_after_seconds
from client.ui.worker import error_notice
from tests.client.test_auth import FakeRestClient, default_handler
from tests.client.test_http_client import FakeOpener, FakeResponse, settings


class RetryAfterTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_http_error_header_is_typed_and_not_automatically_retried(self):
        response = FakeResponse(429, b'{"detail":"must-not-be-displayed"}')
        response.headers = Message()
        response.headers['Retry-After'] = '17'
        opener = FakeOpener(lambda _: response)
        client = HttpClient(settings(), opener=opener)
        with self.assertRaises(HttpResponseError) as raised:
            await client.request('POST', '/login', json_body={'username': 'alice', 'password': 'private-password'})
        self.assertEqual(raised.exception.retry_after, 17)
        self.assertEqual(len(opener.calls), 1)
        self.assertTrue(response.closed)
        notice = error_notice(raised.exception)
        self.assertIn('17 秒', notice.text)
        self.assertIn('不會自動', notice.text)
        self.assertNotIn('must-not-be-displayed', notice.text)
        self.assertNotIn('private-password', str(raised.exception))

    async def test_invalid_ambiguous_and_non_seconds_headers_are_not_used(self):
        for value in ('', '-1', '+2', '1.5', 'true', '١٠', '3, 4', '9' * 1000,
                      str(2**31), 'Wed, 21 Oct 2015 07:28:00 GMT'):
            with self.subTest(value=value[:30]):
                headers = Message()
                headers['Retry-After'] = value
                self.assertIsNone(retry_after_seconds(headers))
        duplicate = Message()
        duplicate['Retry-After'] = '1'
        duplicate['Retry-After'] = '9'
        self.assertIsNone(retry_after_seconds(duplicate))
        self.assertIsNone(retry_after_seconds(Message()))
        for value, expected in (('0', 0), (' 12 ', 12), ('2147483647', 2**31 - 1)):
            headers = Message()
            headers['retry-after'] = value
            self.assertEqual(retry_after_seconds(headers), expected)


class AuthBackoffTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.now, self.mode, self.refreshes = 1000.0, None, 0
        async def handler(method, path, kwargs):
            if method == 'POST' and path in ('/login', '/register') and self.mode == path:
                raise HttpResponseError(429, 'untrusted', (), retry_after=10)
            if path == '/login/refresh':
                self.refreshes += 1
                raise HttpResponseError(429, None, (), retry_after=100)
            if path == '/login':
                return {'access_token': 'fixture-token', 'token_type': 'bearer', 'expires_in': 60}
            return await default_handler(method, path, kwargs)
        self.client = FakeRestClient(handler)
        self.config = settings()
        self.auth = AuthService(self.config, client_factory=lambda _: self.client, clock=lambda: self.now)

    async def asyncTearDown(self):
        self.auth.logout()
        await asyncio.sleep(0)

    async def limited(self, route='/login'):
        self.mode = route
        with self.assertRaises(HttpResponseError):
            if route == '/login':
                await self.auth.login('alice', 'private-password')
            else:
                await self.auth.register('alice', 'private-password')

    async def test_login_and_register_share_server_cooldown_without_retaining_or_resending_password(self):
        await self.limited()
        calls = len(self.client.calls)
        self.now += 3
        for operation in (self.auth.login, self.auth.register):
            with self.assertRaises(HttpResponseError) as raised:
                await operation('alice', 'another-password')
            self.assertEqual(raised.exception.retry_after, 7)
        await asyncio.sleep(.01)
        self.assertEqual(len(self.client.calls), calls)
        self.assertNotIn('private-password', repr(self.auth._auth_backoff))
        self.now += 7
        self.mode = None
        await self.auth.login('alice', 'manually-reentered')
        self.assertEqual(self.auth.state, AuthState.SIGNED_IN)
        self.assertEqual(sum(path == '/login' for _, path, _ in self.client.calls), 2)

    async def test_register_limit_also_blocks_login_and_survives_same_server_reselection(self):
        await self.limited('/register')
        calls = len(self.client.calls)
        self.auth.set_server(self.config)
        with self.assertRaises(HttpResponseError):
            await self.auth.login('alice', 'new-password')
        self.assertEqual(len(self.client.calls), calls)

    async def test_another_server_is_not_blocked_and_switching_back_keeps_deadline(self):
        await self.limited()
        self.mode = None
        other = ClientSettings.from_env({}, rest_url='https://other.example.test', data_dir=str(self.config.data_dir))
        self.auth.set_server(other)
        await self.auth.login('alice', 'another-endpoint')
        calls = len(self.client.calls)
        self.auth.set_server(self.config)
        with self.assertRaises(HttpResponseError):
            await self.auth.login('alice', 'blocked-endpoint')
        self.assertEqual(len(self.client.calls), calls)

    async def test_register_429_preserves_existing_login_and_never_requires_device_revocation(self):
        await self.auth.login('alice', 'password')
        context = self.auth.current_session.context.stamp
        await self.limited('/register')
        self.assertTrue(self.auth.accepts(context))
        self.assertFalse(error_notice(HttpResponseError(429, None, (), retry_after=10)).login_required)

    async def test_refresh_respects_retry_after_without_invalidating_the_still_valid_login(self):
        await self.auth.login('alice', 'password')
        context = self.auth.current_session.context.stamp
        self.now += 30
        self.auth._refresh_if_due()
        while self.auth._refreshing is not None:
            await asyncio.sleep(0)
        self.assertEqual(self.refreshes, 1)
        self.now += 31
        self.auth._refresh_if_due()
        await asyncio.sleep(0)
        self.assertEqual(self.refreshes, 1)
        self.assertTrue(self.auth.accepts(context))
        self.now += 69
        self.auth._refresh_if_due()
        while self.auth._refreshing is not None:
            await asyncio.sleep(0)
        self.assertEqual(self.refreshes, 2)

    async def test_missing_header_has_no_invented_cooldown_or_automatic_retry(self):
        async def missing(*_):
            raise HttpResponseError(429, None, ())
        self.client.handler = missing
        for _ in range(2):
            with self.assertRaises(HttpResponseError):
                await self.auth.login('alice', 'manually-entered')
        self.assertEqual(len(self.client.calls), 2)
        self.assertEqual(len(self.auth._auth_backoff), 0)
