import asyncio
import io
import json
import ssl
import threading
import traceback
import unittest
from email.message import Message
from http.client import BadStatusLine, IncompleteRead
from pathlib import Path
from unittest.mock import patch
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import BaseHandler, HTTPRedirectHandler, ProxyHandler, build_opener
from urllib.response import addinfourl

from client.config import ClientSettings
from client.transport.http_client import (
    HttpClient,
    HttpRequestError,
    HttpResponseError,
    HttpTransportError,
)


def settings():
    return ClientSettings.from_env({}, rest_url="https://chat.example.test/api/", data_dir=str(Path.cwd()))


class FakeResponse(io.BytesIO):
    def __init__(self, status=200, body=b'{"ok": true}'):
        super().__init__(body)
        self.status = status


class FakeOpener:
    def __init__(self, handler):
        self.handler = handler
        self.calls = []

    def open(self, request, *, timeout):
        self.calls.append((request, timeout))
        return self.handler(request)


class HttpClientTests(unittest.IsolatedAsyncioTestCase):
    async def test_base_path_query_encoding_and_timeout_use_client_settings(self):
        response = FakeResponse()
        opener = FakeOpener(lambda request: response)
        client = HttpClient(settings(), timeout=3.5, opener=opener)
        result = await client.request("get", "/messages", params={
            "peer_id": "alice & bob/測試", "device_id": None, "limit": 100,
        })
        request, timeout = opener.calls[0]
        parts = urlsplit(request.full_url)
        self.assertEqual((parts.scheme, parts.netloc, parts.path), ("https", "chat.example.test", "/api/messages"))
        self.assertEqual(parse_qs(parts.query), {"peer_id": ["alice & bob/測試"], "limit": ["100"]})
        self.assertEqual(timeout, 3.5)
        self.assertEqual(request.method, "GET")
        self.assertEqual(request.get_header("Accept"), "application/json")
        self.assertIsNone(request.data)
        self.assertEqual(result, {"ok": True})
        self.assertTrue(response.closed)

    async def test_post_uses_utf8_json_and_preserves_unknown_fields_and_uint64(self):
        payload = {"username": "測試", "password": "private-password"}
        output = {"sequence": 2**64 - 1, "future": {"值": [None, True, 42]}}
        opener = FakeOpener(lambda request: FakeResponse(201, json.dumps(output).encode()))
        client = HttpClient(settings(), opener=opener)
        result = await client.request("POST", "register", json_body=payload)
        request = opener.calls[0][0]
        self.assertEqual(request.full_url, "https://chat.example.test/api/register")
        self.assertEqual(json.loads(request.data), payload)
        self.assertIn("測試".encode(), request.data)
        self.assertEqual(request.get_header("Content-type"), "application/json")
        self.assertIsNone(request.get_header("Authorization"))
        self.assertEqual(result, output)
        self.assertIs(type(result["sequence"]), int)
        self.assertNotIn("private-password", repr(client))

    async def test_unicode_paths_and_preencoded_segments_are_encoded_once(self):
        opener = FakeOpener(lambda request: FakeResponse())
        client = HttpClient(settings(), opener=opener)
        await client.request("GET", "/users/測試")
        await client.request("GET", "/users/a%2Fb")
        self.assertEqual(opener.calls[0][0].full_url, "https://chat.example.test/api/users/%E6%B8%AC%E8%A9%A6")
        self.assertEqual(opener.calls[1][0].full_url, "https://chat.example.test/api/users/a%2Fb")

    async def test_concurrent_tokens_and_anonymous_requests_do_not_share_authentication(self):
        def respond(request):
            return FakeResponse(body=json.dumps({"auth": request.get_header("Authorization")}).encode())

        opener = FakeOpener(respond)
        client = HttpClient(settings(), opener=opener)
        results = await asyncio.gather(
            client.request("GET", "/users/alice", token="alice-private-token"),
            client.request("GET", "/users/bob", token="bob-private-token"),
            client.request("POST", "/login", json_body={"username": "carol", "password": "private"}),
        )
        self.assertEqual(results, [{"auth": "Bearer alice-private-token"}, {"auth": "Bearer bob-private-token"}, {"auth": None}])
        self.assertNotIn("private-token", repr(client))

    async def test_http_status_and_detail_are_available_without_leaking_into_diagnostics(self):
        for status in (401, 403, 404, 409, 503):
            with self.subTest(status=status):
                response = FakeResponse(status, b'{"detail": "private-server-detail"}')
                opener = FakeOpener(lambda request: response)
                with self.assertRaises(HttpResponseError) as caught:
                    await HttpClient(settings(), opener=opener).request("POST", "/login", token="private-token")
                error = caught.exception
                self.assertEqual(error.status_code, status)
                self.assertEqual(error.detail, "private-server-detail")
                self.assertEqual(error.field_errors, ())
                self.assertNotIn("private", str(error) + repr(error))
                self.assertEqual(len(opener.calls), 1)
                self.assertTrue(response.closed)

    async def test_urllib_http_error_body_is_read_and_closed(self):
        body = io.BytesIO(b'{"detail": "user not found"}')

        def reject(request):
            raise HTTPError(request.full_url, 404, "Not Found", {}, body)

        opener = FakeOpener(reject)
        with self.assertRaises(HttpResponseError) as caught:
            await HttpClient(settings(), opener=opener).request("GET", "/users/missing", token="token")
        self.assertEqual(caught.exception.status_code, 404)
        self.assertEqual(caught.exception.detail, "user not found")
        self.assertTrue(body.closed)

    async def test_422_projects_field_errors_without_retaining_input_or_context(self):
        errors = [
            {"loc": ["body", "password"], "msg": "String should have at least 8 characters", "type": "string_too_short", "input": "private-password", "ctx": {"private": "secret"}},
            {"loc": ["body", "items", 0, "name"], "msg": "Field required", "type": "missing"},
        ]
        opener = FakeOpener(lambda request: FakeResponse(422, json.dumps({"detail": errors}).encode()))
        with self.assertRaises(HttpResponseError) as caught:
            await HttpClient(settings(), opener=opener).request("POST", "/register")
        error = caught.exception
        self.assertIsNone(error.detail)
        self.assertEqual(len(error.field_errors), 2)
        first, second = error.field_errors
        self.assertEqual((first.location, first.message, first.code), (tuple(errors[0]["loc"]), errors[0]["msg"], errors[0]["type"]))
        self.assertEqual(second.location, ("body", "items", 0, "name"))
        self.assertFalse(hasattr(first, "input"))
        self.assertFalse(hasattr(first, "ctx"))
        self.assertNotIn("private", str(error) + repr(error) + repr(first))

    async def test_malformed_422_entries_are_ignored_while_status_is_preserved(self):
        entries = [None, "private", {}, {"loc": [True], "msg": "bad", "type": "bad"},
                   {"loc": "password", "msg": "bad", "type": "bad"},
                   {"loc": ["body"], "msg": {"private": True}, "type": "bad"}]
        opener = FakeOpener(lambda request: FakeResponse(422, json.dumps({"detail": entries}).encode()))
        with self.assertRaises(HttpResponseError) as caught:
            await HttpClient(settings(), opener=opener).request("POST", "/devices")
        self.assertEqual(caught.exception.status_code, 422)
        self.assertEqual(caught.exception.field_errors, ())

    async def test_non_json_and_unrecognized_error_bodies_still_preserve_http_status(self):
        for body in (b"<html>private-proxy-error</html>", b"", b'{"detail": {"private": "secret"}}', b'{"detail": NaN}'):
            with self.subTest(body=body):
                response = FakeResponse(503, body)
                opener = FakeOpener(lambda request: response)
                with self.assertRaises(HttpResponseError) as caught:
                    await HttpClient(settings(), opener=opener).request("GET", "/health/db")
                self.assertEqual(caught.exception.status_code, 503)
                self.assertIsNone(caught.exception.detail)
                self.assertNotIn("private", str(caught.exception))
                self.assertTrue(response.closed)

    async def test_success_with_invalid_or_ambiguous_json_is_rejected(self):
        for body in (b"", b"not-json-private", b"\xff", b'{"id": 1, "id": 2}', b'{"value": Infinity}'):
            with self.subTest(body=body):
                response = FakeResponse(body=body)
                opener = FakeOpener(lambda request: response)
                with self.assertRaises(HttpTransportError) as caught:
                    await HttpClient(settings(), opener=opener).request("GET", "/devices")
                self.assertEqual(caught.exception.kind, "invalid_response")
                self.assertTrue(response.closed)

    async def test_empty_204_is_supported(self):
        opener = FakeOpener(lambda request: FakeResponse(204, b""))
        self.assertIsNone(await HttpClient(settings(), opener=opener).request("DELETE", "/devices/device-id", token="token"))

    async def test_timeout_and_network_failures_are_typed_sanitized_and_not_retried(self):
        failures = (
            (TimeoutError("private-timeout"), "timeout"),
            (URLError(TimeoutError("private-timeout")), "timeout"),
            (URLError("private-dns-error"), "network"),
            (ConnectionResetError("private-reset"), "network"),
            (ssl.SSLError("private-certificate-error"), "network"),
            (BadStatusLine("private-protocol-error"), "network"),
            (IncompleteRead(b"private-partial-json"), "network"),
        )
        for failure, kind in failures:
            with self.subTest(failure=type(failure).__name__):
                def fail(request):
                    raise failure

                opener = FakeOpener(fail)
                with self.assertRaises(HttpTransportError) as caught:
                    await HttpClient(settings(), opener=opener).request("POST", "/register", json_body={"password": "private"})
                self.assertEqual(caught.exception.kind, kind)
                self.assertNotIn("private", "".join(traceback.format_exception(caught.exception)))
                self.assertEqual(len(opener.calls), 1)

    async def test_read_failure_still_closes_response(self):
        class BrokenResponse(FakeResponse):
            def read(self):
                raise TimeoutError("private-read-timeout")

        response = BrokenResponse()
        opener = FakeOpener(lambda request: response)
        with self.assertRaises(HttpTransportError) as caught:
            await HttpClient(settings(), opener=opener).request("GET", "/messages")
        self.assertEqual(caught.exception.kind, "timeout")
        self.assertTrue(response.closed)

    async def test_redirect_status_is_not_reissued(self):
        opener = FakeOpener(lambda request: FakeResponse(302, b""))
        with self.assertRaises(HttpResponseError) as caught:
            await HttpClient(settings(), opener=opener).request("POST", "/login", token="private-token")
        self.assertEqual(caught.exception.status_code, 302)
        self.assertEqual(len(opener.calls), 1)

    async def test_default_opener_disables_redirects_and_environment_proxies(self):
        opener = FakeOpener(lambda request: FakeResponse())
        with patch("client.transport.http_client.build_opener", return_value=opener) as build:
            client = HttpClient(settings())
        proxy, redirect = build.call_args.args
        self.assertIsInstance(proxy, ProxyHandler)
        self.assertEqual(proxy.proxies, {})
        self.assertIsInstance(redirect, HTTPRedirectHandler)
        self.assertIsNone(redirect.redirect_request(None, None, 302, "Found", {}, "https://other.example.test"))
        await client.request("GET", "/health")
        self.assertEqual(opener.calls[0][1], 10.0)

    async def test_real_urllib_redirect_processor_does_not_forward_credentials(self):
        for status, location in ((code, target) for code in (301, 302, 303, 307, 308)
                                 for target in ("https://other.example.test/steal", "http://other.example.test/steal")):
            with self.subTest(status=status, location=location):
                calls = []
                responses = []

                class OfflineHandler(BaseHandler):
                    def default_open(self, request):
                        calls.append(request)
                        headers = Message()
                        headers["Location"] = location
                        response = addinfourl(io.BytesIO(b""), headers, request.full_url, status)
                        response.msg = "Redirect"
                        responses.append(response)
                        return response

                # Keep real HTTPErrorProcessor and redirect handling; replace only I/O.
                def offline_opener(*handlers):
                    return build_opener(*handlers, OfflineHandler())

                with patch("client.transport.http_client.build_opener", side_effect=offline_opener):
                    client = HttpClient(settings())
                with self.assertRaises(HttpResponseError) as caught:
                    await client.request("POST", "/login", token="private-token", json_body={"password": "private"})
                self.assertEqual(caught.exception.status_code, status)
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0].full_url, "https://chat.example.test/api/login")
                self.assertTrue(responses[0].closed)

    async def test_invalid_timeout_is_rejected_before_io(self):
        for timeout in (0, -1, True, None, "private", float("nan"), float("inf"), 10**1000):
            with self.subTest(timeout=timeout), self.assertRaises(HttpRequestError) as caught:
                HttpClient(settings(), timeout=timeout)
            self.assertNotIn("private", str(caught.exception))

    async def test_invalid_method_or_path_cannot_escape_the_base_or_send_credentials(self):
        opener = FakeOpener(lambda request: self.fail("Invalid request reached HTTP"))
        client = HttpClient(settings(), opener=opener)
        paths = ("", None, "https://private.example.test/login", "//private.example.test/login",
                 "../private", "/x/%2e%2e/private", "/x\\private", "/login?token=private", "/login#private", "/private\r\n", "/private space", "/\ud800")
        for path in paths:
            with self.subTest(path=path), self.assertRaises(HttpRequestError) as caught:
                await client.request("GET", path, token="private-token")
            self.assertNotIn("private", str(caught.exception))
        for method in (None, "private-method", "CONNECT"):
            with self.subTest(method=method), self.assertRaises(HttpRequestError):
                await client.request(method, "/login")
        self.assertEqual(opener.calls, [])

    async def test_invalid_credentials_query_and_json_are_rejected_before_io(self):
        opener = FakeOpener(lambda request: self.fail("Invalid request reached HTTP"))
        client = HttpClient(settings(), opener=opener)
        for token in ("", "private\r\nInjected: bad", "private token", "私密", 123):
            with self.subTest(token=token), self.assertRaises(HttpRequestError):
                await client.request("GET", "/health", token=token)
        for params in ({"private": []}, {"private": True}, {1: "private"}, "private", {"private": "\ud800"}):
            with self.subTest(params=params), self.assertRaises(HttpRequestError):
                await client.request("GET", "/messages", params=params)
        circular = []
        circular.append(circular)
        for body in ({"private": object()}, {"private": float("nan")}, circular, "\ud800"):
            with self.subTest(body_type=type(body).__name__), self.assertRaises(HttpRequestError) as caught:
                await client.request("POST", "/login", json_body=body)
            self.assertNotIn("private", str(caught.exception))
        self.assertEqual(opener.calls, [])

    async def test_cancelled_wait_does_not_block_loop_and_worker_closes_its_response(self):
        loop = asyncio.get_running_loop()
        started = asyncio.Event()
        release = threading.Event()
        closed = threading.Event()

        class TrackedResponse(FakeResponse):
            def close(self):
                super().close()
                closed.set()

        def respond(request):
            loop.call_soon_threadsafe(started.set)
            if not release.wait(5):
                raise TimeoutError("Test did not release fake response")
            return TrackedResponse()

        opener = FakeOpener(respond)
        task = asyncio.create_task(HttpClient(settings(), opener=opener).request("GET", "/messages", token="token"))
        try:
            await asyncio.wait_for(started.wait(), timeout=3)
            task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await task
        finally:
            release.set()
            self.assertTrue(await asyncio.to_thread(closed.wait, 3))
        self.assertEqual(len(opener.calls), 1)


if __name__ == "__main__":
    unittest.main()
