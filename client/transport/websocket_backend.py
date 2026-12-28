"""Small websockets 14 adapter; raw library exceptions and token URLs stay here."""

import logging
import ssl

from client.config import ConfigurationError, validate_websocket_connection_url
from client.transport.retry_after import retry_after_seconds, valid_retry_after


class WebSocketFailure(Exception):
    """Safe failure metadata; context is a credential-free ContextStamp only."""

    def __init__(self, kind, *, context=None, close_code=None, http_status=None, retryable=False, retry_after=None):
        self.kind = kind
        self.context = context
        self.close_code = close_code
        self.http_status = http_status
        self.retryable = retryable
        self.retry_after = valid_retry_after(retry_after) if http_status == 429 else None
        super().__init__({
            "network": "WebSocket connection failed", "timeout": "WebSocket operation timed out",
            "closed": "WebSocket connection is closed", "not_connected": "WebSocket is not connected",
            "authentication_required": "WebSocket requires a fresh login",
            "device_unavailable": "WebSocket device is unavailable",
            "device_authentication_failed": "WebSocket device authentication failed",
            "device_authentication_timeout": "WebSocket device authentication timed out",
            "close_pending": "Previous WebSocket resources have not closed",
            "handshake_rejected": "WebSocket HTTP handshake was rejected",
            "protocol": "WebSocket transport protocol failed", "tls": "WebSocket TLS verification failed",
            "retries_exhausted": "WebSocket reconnect budget was exhausted",
            "send_unknown": "WebSocket send result is unknown; frame was not retried",
            "frame_too_large": "WebSocket frame exceeds the transport limit",
            "dependency_missing": "Install client/requirements-member2.txt to enable WebSocket",
            "insecure_transport": "WebSocket endpoint requires WSS or loopback WS",
        }[kind])


def closed_failure(code):
    kind = {4401: "authentication_required", 4403: "device_unavailable", 1009: "frame_too_large"}.get(code, "closed")
    return WebSocketFailure(kind, close_code=code, retryable=code in (1001, 1006, 1011, 1012, 1013))


def translate(error, exceptions):
    if isinstance(error, exceptions.ConnectionClosed):
        close = error.rcvd or error.sent
        return closed_failure(close.code if close else 1006)
    if isinstance(error, exceptions.InvalidStatus):
        status = error.response.status_code
        return WebSocketFailure("handshake_rejected", http_status=status, retryable=status in (429, 500, 502, 503, 504),
                                retry_after=retry_after_seconds(getattr(error.response, "headers", None)) if status == 429 else None)
    if isinstance(error, ssl.SSLCertVerificationError):
        return WebSocketFailure("tls")
    if isinstance(error, TimeoutError):
        return WebSocketFailure("timeout", retryable=True)
    if isinstance(error, (OSError, EOFError)):
        return WebSocketFailure("network", retryable=True)
    return WebSocketFailure("protocol")


class _Socket:
    def __init__(self, connection, exceptions):
        self._connection, self._exceptions = connection, exceptions

    async def recv(self):
        try:
            return await self._connection.recv()
        except Exception as error:
            raise translate(error, self._exceptions) from None

    async def send(self, frame):
        try:
            await self._connection.send(frame)
        except Exception as error:
            raise translate(error, self._exceptions) from None

    async def close(self):
        try:
            await self._connection.close()
        except Exception as error:
            raise translate(error, self._exceptions) from None


async def connect_websocket(url, *, open_timeout, close_timeout):
    try:
        url = validate_websocket_connection_url(url)
    except ConfigurationError:
        raise WebSocketFailure("insecure_transport") from None
    try:
        from websockets.asyncio.client import connect
        from websockets import exceptions
    except ImportError:
        raise WebSocketFailure("dependency_missing") from None

    class NoRedirectConnect(connect):
        # websockets 14 otherwise follows redirects during its opening handshake.
        def process_redirect(self, error):
            return error

    # Library debug records may contain token-bearing URLs or entire frames.
    logger = logging.Logger("infosec_chatroom.client.websocket.network", level=logging.CRITICAL + 1)
    logger.addHandler(logging.NullHandler())
    logger.propagate = False
    try:
        connection = await NoRedirectConnect(
            url, open_timeout=open_timeout, close_timeout=close_timeout,
            max_size=131072 * 4, max_queue=16, compression=None, logger=logger,
        )
        return _Socket(connection, exceptions)
    except Exception as error:
        raise translate(error, exceptions) from None
