import ssl
import sys
import types
import unittest
from unittest.mock import patch

from client.transport.websocket_backend import WebSocketFailure, connect_websocket, translate


class Closed(Exception):
    def __init__(self, code):
        self.rcvd = types.SimpleNamespace(code=code) if code else None
        self.sent = None


class InvalidStatus(Exception):
    def __init__(self, status):
        self.response = types.SimpleNamespace(status_code=status)


EXCEPTIONS = types.SimpleNamespace(ConnectionClosed=Closed, InvalidStatus=InvalidStatus)


class BackendTests(unittest.IsolatedAsyncioTestCase):
    async def test_plaintext_remote_connector_rejects_before_loading_network_library(self):
        with patch.dict(sys.modules, {"websockets": None}):
            for url in ("ws://server:8000/ws?token=private", "ws://192.168.1.20/ws?token=private",
                        "ws://localhost.example.test/ws?token=private"):
                with self.subTest(url=url), self.assertRaises(WebSocketFailure) as caught:
                    await connect_websocket(url, open_timeout=1, close_timeout=1)
                self.assertEqual(caught.exception.kind, "insecure_transport")
                self.assertFalse(caught.exception.retryable)
                self.assertNotIn("private", str(caught.exception) + repr(caught.exception))

    async def test_missing_dependency_has_an_actionable_safe_error(self):
        with patch.dict(sys.modules, {"websockets": None}):
            with self.assertRaises(WebSocketFailure) as caught:
                await connect_websocket("wss://example.test/ws?token=private", open_timeout=1, close_timeout=1)
        self.assertEqual(caught.exception.kind, "dependency_missing")
        self.assertNotIn("private", str(caught.exception))

    async def test_library_exception_translation_retains_only_codes_and_retry_policy(self):
        for error, kind, retryable in (
            (Closed(4401), "authentication_required", False), (Closed(4403), "device_unavailable", False),
            (Closed(1000), "closed", False), (Closed(None), "closed", True),
            (Closed(1009), "frame_too_large", False), (InvalidStatus(403), "handshake_rejected", False),
            (InvalidStatus(503), "handshake_rejected", True),
            (TimeoutError("private"), "timeout", True), (OSError("private"), "network", True),
            (ssl.SSLCertVerificationError("private"), "tls", False), (RuntimeError("private"), "protocol", False),
        ):
            with self.subTest(error=type(error).__name__):
                result = translate(error, EXCEPTIONS)
                self.assertEqual((result.kind, result.retryable), (kind, retryable))
                self.assertNotIn("private", str(result) + repr(result))

    async def test_connector_configuration_redirect_policy_and_raw_socket_adapter(self):
        instances = []

        class RawSocket:
            async def recv(self):
                return ' {"opaque": true} '

            async def send(self, frame):
                self.sent = frame

            async def close(self):
                self.closed = True

        raw = RawSocket()

        class Connect:
            def __init__(self, url, **options):
                self.url, self.options = url, options
                instances.append(self)

            def __await__(self):
                async def establish():
                    return raw
                return establish().__await__()

        module = types.ModuleType("websockets")
        module.exceptions = EXCEPTIONS
        client = types.ModuleType("websockets.asyncio.client")
        client.connect = Connect
        modules = {"websockets": module, "websockets.asyncio": types.ModuleType("websockets.asyncio"),
                   "websockets.asyncio.client": client}
        with patch.dict(sys.modules, modules):
            socket = await connect_websocket("wss://example.test/ws?token=private", open_timeout=2, close_timeout=3)
        instance = instances[0]
        redirect = InvalidStatus(302)
        self.assertIs(instance.process_redirect(redirect), redirect)
        self.assertEqual(instance.options["max_size"], 131072 * 4)
        self.assertIsNone(instance.options["compression"])
        self.assertFalse(instance.options["logger"].propagate)
        self.assertFalse(instance.options["logger"].isEnabledFor(50))
        self.assertEqual(await socket.recv(), ' {"opaque": true} ')
        await socket.send("same-original-frame")
        self.assertEqual(raw.sent, "same-original-frame")
        await socket.close()
        self.assertTrue(raw.closed)


if __name__ == "__main__":
    unittest.main()
