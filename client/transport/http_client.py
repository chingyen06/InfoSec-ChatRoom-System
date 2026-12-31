"""JSON REST requests, independent of authentication and endpoint workflows.

Blocking standard-library I/O runs off the caller's event loop. Cancelling an
await discards its result; an already running worker finishes on response or I/O
timeout and closes its own response. Callers must still check login generations
before applying results. Requests have no automatic retries or redirects.
"""

from __future__ import annotations

import asyncio
import http.client
import json
import math
from collections.abc import Mapping
from contextlib import closing
from dataclasses import dataclass
from typing import Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from client.config import ClientSettings, validate_transport_urls
from client.transport.retry_after import retry_after_seconds, valid_retry_after


class HttpRequestError(ValueError):
    """Invalid local request; diagnostics exclude supplied values."""


class HttpClientError(Exception):
    """Base for failures callers can present without exposing a raw request."""


class HttpTransportError(HttpClientError):
    """kind is timeout, network, or invalid_response; diagnostics omit raw I/O."""

    def __init__(self, kind: str):
        self.kind = kind
        super().__init__({
            "timeout": "HTTP request timed out",
            "network": "HTTP connection failed",
            "invalid_response": "HTTP response was not valid JSON",
        }[kind])


@dataclass(frozen=True, repr=False)
class FieldError:
    """Untrusted server text for explicit display, never input or ctx values."""

    location: tuple[str | int, ...]
    message: str
    code: str


class HttpResponseError(HttpClientError):
    """HTTP rejection; untrusted detail is excluded from str/repr and logs."""

    def __init__(self, status_code: int, detail: str | None, field_errors: tuple[FieldError, ...], *, retry_after=None):
        self.status_code = status_code
        self.detail = detail
        self.field_errors = field_errors
        self.retry_after = valid_retry_after(retry_after) if status_code == 429 else None
        super().__init__(f"HTTP request failed ({status_code})")


class _Response(Protocol):
    status: int

    def read(self, size: int = -1) -> bytes: ...
    def close(self) -> None: ...


class _Opener(Protocol):
    def open(self, request: Request, *, timeout: float) -> _Response: ...


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Preserve both the configured origin and POST semantics.
        return None


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError
        result[key] = value
    return result


def _invalid_constant(value):
    raise ValueError


def _decode(body: bytes):
    return json.loads(body, object_pairs_hook=_unique_object, parse_constant=_invalid_constant)


def _response_error(status: int, payload: object, retry_after=None) -> HttpResponseError:
    detail = payload.get("detail") if isinstance(payload, dict) else None
    fields = []
    if status == 422 and isinstance(detail, list):
        for item in detail:
            if not isinstance(item, dict):
                continue
            location, message, code = item.get("loc"), item.get("msg"), item.get("type")
            if (
                isinstance(location, list)
                and all(type(part) in (str, int) for part in location)
                and isinstance(message, str)
                and isinstance(code, str)
            ):
                fields.append(FieldError(tuple(location), message, code))
    return HttpResponseError(status, detail if isinstance(detail, str) else None, tuple(fields), retry_after=retry_after)


class HttpClient:
    """Use settings.rest_url; credentials belong only to individual requests.

    opener is an injection seam for offline tests. The default opener verifies
    HTTPS certificates, ignores environment proxies, and does not follow redirects.
    Every request owns and closes its response; no login/session state is stored.
    """

    def __init__(self, settings: ClientSettings, *, timeout: float = 10.0, opener: _Opener | None = None):
        try:
            if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout <= 0:
                raise ValueError
        except (ValueError, OverflowError):
            raise HttpRequestError("HTTP timeout must be a positive finite number") from None
        self._base_url, _ = validate_transport_urls(settings.rest_url, settings.ws_url)
        self._timeout = float(timeout)
        self._opener = opener if opener is not None else build_opener(ProxyHandler({}), _NoRedirect())

    async def request(
        self,
        method: str,
        path: str,
        *,
        token: str | None = None,
        params: Mapping[str, str | int | None] | None = None,
        json_body: object = None,
        max_response_bytes: int | None = None,
    ):
        """Return decoded JSON (None for empty 204); raise typed failures.

        path is an API path, such as /login, appended to the configured base
        path. Supply query parameters through params; percent-encode reserved
        characters within dynamic path segments. Unicode is encoded as UTF-8.
        This method does not refresh credentials or retry writes.
        """
        if type(method) is not str or method.upper() not in {"GET", "POST", "DELETE"}:
            raise HttpRequestError("HTTP method is not supported")
        if type(path) is not str or not path or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in path):
            raise HttpRequestError("HTTP path must be a relative API path")
        try:
            parts = urlsplit(path)
            if (
                parts.scheme or parts.netloc or path.startswith("//") or "\\" in path
                or "?" in path or "#" in path
                or any(part in (".", "..") for part in unquote(path).split("/"))
            ):
                raise ValueError
        except ValueError:
            raise HttpRequestError("HTTP path must be a relative API path") from None
        try:
            url = self._base_url + "/" + quote(path.lstrip("/"), safe="/%:@!$&'()*+,;=-._~")
        except UnicodeError:
            raise HttpRequestError("HTTP path must be representable as UTF-8") from None
        if params is not None:
            if not isinstance(params, Mapping) or any(
                type(key) is not str or (value is not None and type(value) not in (str, int))
                for key, value in params.items()
            ):
                raise HttpRequestError("HTTP query parameters must be strings or integers")
            try:
                query = urlencode({key: value for key, value in params.items() if value is not None})
            except UnicodeError:
                raise HttpRequestError("HTTP query must be representable as UTF-8") from None
            if query:
                url += "?" + query
        headers = {"Accept": "application/json"}
        if token is not None:
            if type(token) is not str or not token or any(not 33 <= ord(char) <= 126 for char in token):
                raise HttpRequestError("Bearer token must be a nonempty ASCII credential without whitespace")
            headers["Authorization"] = "Bearer " + token
        body = None
        if json_body is not None:
            try:
                body = json.dumps(json_body, ensure_ascii=False, allow_nan=False).encode("utf-8")
            except (TypeError, ValueError, UnicodeError, RecursionError):
                raise HttpRequestError("HTTP body must be representable JSON") from None
            headers["Content-Type"] = "application/json"
        request = Request(url, data=body, headers=headers, method=method.upper())
        if max_response_bytes is not None and (type(max_response_bytes) is not int or max_response_bytes <= 0):
            raise HttpRequestError("Invalid response limit")
        status, raw, retry_after = await asyncio.to_thread(self._perform, request, max_response_bytes)
        try:
            payload = None if status == 204 and not raw else _decode(raw)
        except (ValueError, UnicodeError, RecursionError):
            if 200 <= status < 300:
                raise HttpTransportError("invalid_response") from None
            payload = None
        if not 200 <= status < 300:
            raise _response_error(status, payload, retry_after)
        return payload

    def _perform(self, request: Request, limit: int | None = None) -> tuple[int, bytes, int | None]:
        try:
            try:
                response = self._opener.open(request, timeout=self._timeout)
            except HTTPError as error:
                response = error
            with closing(response):
                raw = response.read() if limit is None else response.read(limit + 1)
                if limit is not None and len(raw) > limit:
                    raise HttpTransportError("invalid_response")
                retry_after = retry_after_seconds(getattr(response, "headers", None)) if response.status == 429 else None
                return response.status, raw, retry_after
        except TimeoutError:
            raise HttpTransportError("timeout") from None
        except URLError as error:
            kind = "timeout" if isinstance(error.reason, TimeoutError) else "network"
            raise HttpTransportError(kind) from None
        except (OSError, http.client.HTTPException):
            raise HttpTransportError("network") from None
        except (ValueError, UnicodeError):
            raise HttpRequestError("HTTP URL is not supported by the connection") from None
