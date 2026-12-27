import asyncio
import json
import unittest
from dataclasses import asdict
from pathlib import Path
from urllib.parse import quote, unquote, urlsplit

from client.application.auth import (
    AuthenticationRequired,
    AuthProtocolError,
    AuthService,
    AuthState,
    StaleOperationError,
)
from client.application.context import ApplicationContractError
from client.config import ClientSettings
from client.transport.http_client import HttpClient, HttpResponseError, HttpTransportError
from tests.client.test_http_client import FakeOpener, FakeResponse
from tests.client.test_messages import ALICE, BOB

SERVER = "https://chat.example.test/api"
OTHER_SERVER = "https://other.example.test/api"


def settings(server=SERVER):
    return ClientSettings.from_env({}, rest_url=server, data_dir=str(Path.cwd()))


def profile(username):
    return {"id": BOB if username == "bob" else ALICE, "username": username}


async def default_handler(method, path, kwargs):
    if path == "/login":
        return {"access_token": "private-token-" + quote(kwargs["json_body"]["username"], safe=""), "token_type": "bearer"}
    if path == "/register":
        return profile(kwargs["json_body"]["username"])
    if path.startswith("/users/"):
        return profile(unquote(path.removeprefix("/users/")))
    return {"ok": True}


class FakeRestClient:
    def __init__(self, handler=default_handler):
        self.handler = handler
        self.calls = []

    async def request(self, method, path, **kwargs):
        self.calls.append((method, path, kwargs))
        return await self.handler(method, path, kwargs)


class DelayedResponse:
    """Model work that observes cancellation but cannot stop its result source."""

    def __init__(self):
        self.started = asyncio.Event()
        self.release = asyncio.Event()
        self.cancelled = asyncio.Event()

    async def wait(self, value=None, error=None):
        self.started.set()
        while not self.release.is_set():
            try:
                await self.release.wait()
            except asyncio.CancelledError:
                self.cancelled.set()
        if error is not None:
            raise error
        return value


class LoginExtensionTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.now, self.refreshes, self.lifetime, self.answer = 1000.0, [], 3600, None

        async def handler(method, path, kwargs):
            if path == "/login":
                return {"access_token": "token-0", "token_type": "bearer", "expires_in": self.lifetime}
            if path == "/login/refresh":
                self.refreshes.append((method, kwargs["token"]))
                if self.answer is not None:
                    return await self.answer()
                return {"access_token": f"token-{len(self.refreshes)}", "token_type": "bearer", "expires_in": self.lifetime}
            return await default_handler(method, path, kwargs)

        self.client = FakeRestClient(handler)
        self.auth = AuthService(settings(), client_factory=lambda _: self.client, clock=lambda: self.now)
        self.addCleanup(self.auth.logout)
        await self.auth.login("alice", "fixture-password")

    async def request(self):
        result = await self.auth.request("GET", "/example")
        while self.auth._refreshing is not None:
            await asyncio.sleep(0)
        return result

    def token(self):
        return self.auth.current_session.context.access_token

    async def test_requests_extend_the_login_after_half_its_lifetime(self):
        stamp = self.auth.current_session.context.stamp
        self.now += 1799
        await self.request()
        self.assertEqual((self.refreshes, self.token()), ([], "token-0"))
        self.now += 1
        result = await self.request()
        self.assertEqual((self.refreshes, self.token()), ([("POST", "token-0")], "token-1"))
        self.assertEqual((result.context, self.auth.current_session.context.stamp), (stamp, stamp))
        self.assertTrue(self.auth.accepts(stamp))
        await self.request()
        self.assertEqual(len(self.refreshes), 1)
        self.assertEqual(self.client.calls[-1][2]["token"], "token-1")

    async def test_local_work_alone_also_extends_an_idle_login(self):
        async def local(context):
            return context.access_token
        self.now += 1800
        self.assertEqual((await self.auth.run(local)).value, "token-0")
        while self.auth._refreshing is not None:
            await asyncio.sleep(0)
        self.assertEqual((await self.auth.run(local)).value, "token-1")
        self.assertEqual(len(self.refreshes), 1)

    async def test_failed_extension_keeps_the_login_and_waits_before_retrying(self):
        async def fail():
            raise self.error
        self.answer = fail
        self.now += 1800
        for index, error in enumerate((HttpTransportError("timeout"), HttpResponseError(403, None, ()),
                                       HttpResponseError(401, None, ()), HttpResponseError(404, None, ())), 1):
            self.error = error
            await self.request()
            await self.request()
            self.assertEqual((len(self.refreshes), self.token(), self.auth.state), (index, "token-0", AuthState.SIGNED_IN))
            self.now += AuthService.REFRESH_RETRY
        self.answer = None
        await self.request()
        self.assertEqual(self.token(), "token-5")

    async def test_extension_stops_at_the_servers_total_limit(self):
        self.now += 1800
        self.lifetime = 1800
        await self.request()
        self.now += 1700
        await self.request()
        self.assertEqual((len(self.refreshes), self.token()), (1, "token-1"))

    async def test_servers_without_a_lifetime_are_never_asked(self):
        for value in (None, 0, -1, True, "3600", 10 ** 9):
            self.lifetime = value
            await self.auth.login("alice", "fixture-password")
            self.now += 10 ** 7
            await self.request()
        self.assertEqual(self.refreshes, [])

    async def test_pending_extension_never_crosses_a_login_change(self):
        delayed = DelayedResponse()
        self.answer = lambda: delayed.wait({"access_token": "late", "token_type": "bearer", "expires_in": 3600})
        self.now += 1800
        await self.auth.request("GET", "/example")
        await delayed.started.wait()
        await self.auth.login("alice", "fixture-password")
        delayed.release.set()
        while self.auth._refreshing is not None:
            await asyncio.sleep(0)
        self.assertEqual(self.token(), "token-0")

    async def test_binding_a_device_keeps_the_extended_token(self):
        self.now += 1800
        await self.request()
        self.auth.bind_device(self.auth.current_session.context.stamp, BOB)
        self.assertEqual(self.token(), "token-1")


class AuthServiceTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.client = FakeRestClient()
        self.auth = AuthService(settings(), client_factory=lambda config: self.client)

    async def asyncSetUp(self):
        self.loop_errors = []
        asyncio.get_running_loop().set_exception_handler(lambda loop, context: self.loop_errors.append(context))

    async def asyncTearDown(self):
        # Let retired jobs and their completion callbacks finish before checking.
        await asyncio.sleep(0)
        await asyncio.sleep(0)
        self.assertEqual(self.loop_errors, [], "Background work emitted an unhandled exception")

    async def test_register_returns_profile_without_implicitly_logging_in(self):
        user = await self.auth.register("alice", "private-password")
        self.assertEqual((user.id, user.username), (ALICE, "alice"))
        self.assertEqual(self.auth.state, AuthState.SIGNED_OUT)
        self.assertIsNone(self.auth.current_session)
        self.assertEqual(self.client.calls, [("POST", "/register", {"json_body": {"username": "alice", "password": "private-password"}})])

    async def test_login_verifies_self_before_publishing_a_context(self):
        session = await self.auth.login("alice", "private-password")
        self.assertIs(self.auth.current_session, session)
        self.assertEqual(self.auth.state, AuthState.SIGNED_IN)
        self.assertEqual(session.context.scope.server_url, SERVER)
        self.assertEqual(session.context.scope.account_id, ALICE)
        self.assertEqual(session.context.access_token, "private-token-alice")
        self.assertIsNone(session.context.device_id)
        self.assertTrue(self.auth.accepts(session.context.stamp))
        self.assertEqual(self.client.calls[1], ("GET", "/users/alice", {"token": "private-token-alice"}))
        self.assertNotIn("private", repr(session) + repr(session.context) + repr(self.auth))

    async def test_register_while_signed_in_does_not_replace_the_login(self):
        session = await self.auth.login("alice", "password")
        await self.auth.register("bob", "password")
        self.assertIs(self.auth.current_session, session)
        self.assertEqual(self.auth.state, AuthState.SIGNED_IN)

    async def test_fresh_login_to_the_same_account_has_a_new_generation(self):
        old = await self.auth.login("alice", "password")
        current = await self.auth.login("alice", "password")
        self.assertNotEqual(old.context.login_id, current.context.login_id)
        self.assertFalse(self.auth.accepts(old.context.stamp))
        self.assertTrue(self.auth.accepts(current.context.stamp))

    async def test_get_self_and_authenticated_requests_use_current_token_and_stamp(self):
        session = await self.auth.login("alice", "password")
        result = await self.auth.get_self()
        self.assertEqual(result.value.id, ALICE)
        self.assertEqual(result.context, session.context.stamp)
        self.assertNotIn("access_token", asdict(result.context))
        result = await self.auth.request("GET", "/messages", params={"peer_id": BOB})
        self.assertEqual(result.value, {"ok": True})
        self.assertEqual(self.client.calls[-1], ("GET", "/messages", {
            "token": "private-token-alice", "params": {"peer_id": BOB}, "json_body": None,
        }))

    async def test_unicode_and_reserved_characters_in_usernames_are_encoded(self):
        username = "測試 ?#%"
        await self.auth.login(username, "password")
        self.assertEqual(self.client.calls[-1][1], "/users/%E6%B8%AC%E8%A9%A6%20%3F%23%25")
        user = await self.auth.get_self()
        self.assertEqual(user.value.username, username)

    async def test_unauthenticated_operations_fail_without_http(self):
        for operation in (self.auth.get_self, lambda: self.auth.request("GET", "/devices"),
                          lambda: self.auth.run(lambda context: asyncio.sleep(0))):
            with self.assertRaises(AuthenticationRequired):
                await operation()
        self.assertEqual(self.client.calls, [])

    async def test_registration_and_login_http_errors_are_preserved(self):
        for status, operation in ((409, self.auth.register), (422, self.auth.register), (401, self.auth.login)):
            with self.subTest(status=status):
                error = HttpResponseError(status, "private-server-detail", ())

                async def reject(method, path, kwargs):
                    raise error

                self.client.handler = reject
                with self.assertRaises(HttpResponseError) as caught:
                    await operation("alice", "password")
                self.assertIs(caught.exception, error)
                self.assertEqual(self.auth.state, AuthState.SIGNED_OUT)
                self.assertIsNone(self.auth.current_session)

    async def test_failed_new_login_drops_the_previous_account(self):
        old = await self.auth.login("alice", "password")

        async def reject(method, path, kwargs):
            raise HttpTransportError("network")

        self.client.handler = reject
        with self.assertRaises(HttpTransportError):
            await self.auth.login("bob", "password")
        self.assertIsNone(self.auth.current_session)
        self.assertEqual(self.auth.state, AuthState.SIGNED_OUT)
        self.assertFalse(self.auth.accepts(old.context.stamp))

    async def test_malformed_token_responses_cannot_establish_a_login(self):
        for payload in (None, {}, {"access_token": "private", "token_type": "basic"},
                        {"access_token": "private\r\n", "token_type": "bearer"},
                        {"access_token": 1, "token_type": "bearer"},
                        {"access_token": "私密", "token_type": "bearer"}):
            with self.subTest(payload_type=type(payload).__name__):
                async def respond(method, path, kwargs):
                    return payload

                self.client.handler = respond
                with self.assertRaises(AuthProtocolError) as caught:
                    await self.auth.login("alice", "password")
                self.assertNotIn("private", str(caught.exception))
                self.assertIsNone(self.auth.current_session)
                self.assertEqual(self.auth.state, AuthState.SIGNED_OUT)
        self.assertTrue(all(path == "/login" for _, path, _ in self.client.calls))

    async def test_inconsistent_self_response_cannot_publish_a_context(self):
        for payload in ([], {}, {"id": "private-invalid-id", "username": "alice"}, profile("bob")):
            with self.subTest(payload=payload):
                async def respond(method, path, kwargs):
                    return payload if path.startswith("/users/") else await default_handler(method, path, kwargs)

                self.client.handler = respond
                with self.assertRaises(AuthProtocolError):
                    await self.auth.login("alice", "password")
                self.assertIsNone(self.auth.current_session)

    async def test_self_rejection_after_token_issuance_does_not_retain_a_session(self):
        async def respond(method, path, kwargs):
            if path.startswith("/users/"):
                raise HttpResponseError(401, "invalid token", ())
            return await default_handler(method, path, kwargs)

        self.client.handler = respond
        with self.assertRaises(HttpResponseError):
            await self.auth.login("alice", "password")
        self.assertIsNone(self.auth.current_session)
        self.assertEqual(self.auth.state, AuthState.SIGNED_OUT)

    async def test_get_self_rejects_a_changed_account_id(self):
        session = await self.auth.login("alice", "password")

        async def respond(method, path, kwargs):
            return {"id": BOB, "username": "alice"}

        self.client.handler = respond
        with self.assertRaises(AuthProtocolError):
            await self.auth.get_self()
        self.assertIs(self.auth.current_session, session)

    async def test_current_401_requires_fresh_login_without_refresh_or_retries(self):
        old = await self.auth.login("alice", "password")

        async def expired(method, path, kwargs):
            raise HttpResponseError(401, "token expired", ())

        self.client.handler = expired
        before = len(self.client.calls)
        with self.assertRaises(AuthenticationRequired):
            await self.auth.request("GET", "/devices")
        self.assertEqual(len(self.client.calls), before + 1)
        self.assertEqual(self.auth.state, AuthState.REAUTH_REQUIRED)
        self.assertIsNone(self.auth.current_session)
        self.assertFalse(self.auth.accepts(old.context.stamp))
        with self.assertRaises(AuthenticationRequired):
            await self.auth.get_self()
        self.client.handler = default_handler
        new = await self.auth.login("alice", "password")
        self.assertNotEqual(old.context.login_id, new.context.login_id)
        self.assertEqual(self.auth.state, AuthState.SIGNED_IN)
        self.assertFalse(any("refresh" in path for _, path, _ in self.client.calls))

    async def test_non_401_errors_do_not_invalidate_current_login(self):
        session = await self.auth.login("alice", "password")
        for error in (HttpResponseError(403, "forbidden", ()), HttpResponseError(404, "not found", ()), HttpTransportError("timeout")):
            with self.subTest(error=type(error).__name__):
                async def reject(method, path, kwargs):
                    raise error

                self.client.handler = reject
                with self.assertRaises(type(error)):
                    await self.auth.request("GET", "/devices")
                self.assertIs(self.auth.current_session, session)

    async def test_expired_login_cancels_other_work_and_rejects_its_late_result(self):
        await self.auth.login("alice", "password")
        delayed = DelayedResponse()
        task = asyncio.create_task(self.auth.run(lambda context: delayed.wait("old-result")))

        async def expired(method, path, kwargs):
            raise HttpResponseError(401, "token expired", ())

        try:
            await asyncio.wait_for(delayed.started.wait(), 2)
            self.client.handler = expired
            with self.assertRaises(AuthenticationRequired):
                await self.auth.request("GET", "/devices")
            await asyncio.wait_for(delayed.cancelled.wait(), 2)
        finally:
            delayed.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertIsNone(self.auth.current_session)
        self.assertEqual(self.auth.state, AuthState.REAUTH_REQUIRED)

    async def test_logout_clears_state_immediately_and_cancels_pending_work(self):
        old = await self.auth.login("alice", "password")
        started, cancelled = asyncio.Event(), asyncio.Event()

        async def work(context):
            started.set()
            try:
                await asyncio.Future()
            finally:
                cancelled.set()

        task = asyncio.create_task(self.auth.run(work))
        await asyncio.wait_for(started.wait(), 2)
        self.auth.logout()
        self.assertIsNone(self.auth.current_session)
        self.assertEqual(self.auth.state, AuthState.SIGNED_OUT)
        self.assertFalse(self.auth.accepts(old.context.stamp))
        with self.assertRaises(asyncio.CancelledError):
            await task
        self.assertTrue(cancelled.is_set())
        self.auth.logout()

    async def test_old_results_and_late_401_cannot_affect_a_new_account(self):
        for failure in (None, HttpResponseError(401, "old token expired", ()), HttpTransportError("network")):
            with self.subTest(failure=type(failure).__name__):
                await self.auth.login("alice", "password")
                delayed = DelayedResponse()
                task = asyncio.create_task(self.auth.run(lambda context: delayed.wait("old-private-result", failure)))
                try:
                    await asyncio.wait_for(delayed.started.wait(), 2)
                    current = await self.auth.login("bob", "password")
                    await asyncio.wait_for(delayed.cancelled.wait(), 2)
                finally:
                    delayed.release.set()
                with self.assertRaises(StaleOperationError):
                    await task
                self.assertIs(self.auth.current_session, current)
                self.assertEqual(current.context.scope.account_id, BOB)
                self.assertEqual(self.auth.state, AuthState.SIGNED_IN)

    async def test_queued_results_must_be_rechecked_after_switching_accounts(self):
        await self.auth.login("alice", "password")
        result = await self.auth.request("GET", "/devices")
        self.assertTrue(self.auth.accepts(result.context))
        await self.auth.login("bob", "password")
        self.assertFalse(self.auth.accepts(result.context))

    async def test_old_login_cannot_continue_after_its_post_completes_late(self):
        delayed = DelayedResponse()

        async def respond(method, path, kwargs):
            if path == "/login" and kwargs["json_body"]["username"] == "alice":
                return await delayed.wait({"access_token": "private-old-token", "token_type": "bearer"})
            return await default_handler(method, path, kwargs)

        self.client.handler = respond
        old = asyncio.create_task(self.auth.login("alice", "password"))
        try:
            await asyncio.wait_for(delayed.started.wait(), 2)
            self.assertEqual(self.auth.state, AuthState.SIGNING_IN)
            self.assertIsNone(self.auth.current_session)
            current = await self.auth.login("bob", "password")
        finally:
            delayed.release.set()
        with self.assertRaises(StaleOperationError):
            await old
        self.assertIs(self.auth.current_session, current)
        self.assertFalse(any(path == "/users/alice" for _, path, _ in self.client.calls))

    async def test_late_self_result_from_old_login_cannot_publish_or_clear_new_context(self):
        delayed = DelayedResponse()

        async def respond(method, path, kwargs):
            if path == "/users/alice":
                return await delayed.wait(profile("alice"))
            return await default_handler(method, path, kwargs)

        self.client.handler = respond
        old = asyncio.create_task(self.auth.login("alice", "password"))
        try:
            await asyncio.wait_for(delayed.started.wait(), 2)
            current = await self.auth.login("bob", "password")
        finally:
            delayed.release.set()
        with self.assertRaises(StaleOperationError):
            await old
        self.assertIs(self.auth.current_session, current)

    async def test_server_switch_binds_new_client_and_discards_old_login(self):
        old_client, new_client = self.client, FakeRestClient()
        configs = []

        def factory(config):
            configs.append(config.rest_url)
            return old_client if config.rest_url == SERVER else new_client

        auth = AuthService(settings(), client_factory=factory)
        delayed = DelayedResponse()

        async def respond(method, path, kwargs):
            return await delayed.wait({"access_token": "old-token", "token_type": "bearer"})

        old_client.handler = respond
        old = asyncio.create_task(auth.login("alice", "password"))
        try:
            await asyncio.wait_for(delayed.started.wait(), 2)
            auth.set_server(settings(OTHER_SERVER))
            self.assertEqual(auth.state, AuthState.SIGNED_OUT)
            current = await auth.login("alice", "password")
        finally:
            delayed.release.set()
        with self.assertRaises(StaleOperationError):
            await old
        self.assertEqual(configs, [SERVER, OTHER_SERVER])
        self.assertEqual(current.context.scope.server_url, OTHER_SERVER)
        self.assertIs(auth.current_session, current)
        self.assertEqual(len(old_client.calls), 1)

    async def test_registration_result_is_discarded_after_server_switch(self):
        delayed = DelayedResponse()

        async def respond(method, path, kwargs):
            return await delayed.wait(profile("alice"))

        self.client.handler = respond
        task = asyncio.create_task(self.auth.register("alice", "password"))
        try:
            await asyncio.wait_for(delayed.started.wait(), 2)
            self.auth.set_server(settings(OTHER_SERVER))
        finally:
            delayed.release.set()
        with self.assertRaises(StaleOperationError):
            await task
        self.assertIsNone(self.auth.current_session)

    async def test_cancelling_login_caller_cannot_leave_a_late_authenticated_session(self):
        delayed = DelayedResponse()

        async def respond(method, path, kwargs):
            return await delayed.wait({"access_token": "private-token", "token_type": "bearer"})

        self.client.handler = respond
        task = asyncio.create_task(self.auth.login("alice", "password"))
        try:
            await asyncio.wait_for(delayed.started.wait(), 2)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
            self.assertIsNone(self.auth.current_session)
            self.assertEqual(self.auth.state, AuthState.SIGNED_OUT)
        finally:
            delayed.release.set()
        await asyncio.sleep(0)
        self.assertIsNone(self.auth.current_session)
        self.assertEqual(len(self.client.calls), 1)

    async def test_invalid_local_credentials_leave_current_login_untouched(self):
        session = await self.auth.login("alice", "password")
        before = len(self.client.calls)
        for username, password in (("", "private"), (None, "private"), ("alice", b"private"), ("\ud800", "private")):
            for operation in (self.auth.login, self.auth.register):
                with self.subTest(operation=operation.__name__), self.assertRaises(ApplicationContractError) as caught:
                    await operation(username, password)
                self.assertNotIn("private", str(caught.exception))
        self.assertIs(self.auth.current_session, session)
        self.assertEqual(len(self.client.calls), before)

    async def test_real_http_adapter_runs_existing_auth_routes_without_extra_dependencies(self):
        def respond(request):
            path = urlsplit(request.full_url).path
            if path.endswith("/login"):
                self.assertEqual(json.loads(request.data), {"username": "alice", "password": "private-password"})
                payload = {"access_token": "opaque-not-decoded-as-jwt", "token_type": "Bearer"}
            elif path.endswith("/register"):
                payload = profile("alice")
            else:
                self.assertEqual(path, "/api/users/alice")
                self.assertEqual(request.get_header("Authorization"), "Bearer opaque-not-decoded-as-jwt")
                payload = profile("alice")
            return FakeResponse(201 if path.endswith("/register") else 200, json.dumps(payload).encode())

        opener = FakeOpener(respond)
        auth = AuthService(settings(), client_factory=lambda config: HttpClient(config, opener=opener))
        await auth.register("alice", "private-password")
        await auth.login("alice", "private-password")
        result = await auth.get_self()
        self.assertEqual(result.value.id, ALICE)
        self.assertEqual(len(opener.calls), 4)
        self.assertEqual(auth.state, AuthState.SIGNED_IN)


if __name__ == "__main__":
    unittest.main()
