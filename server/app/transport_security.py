from collections.abc import Collection
from urllib.parse import urlsplit

from starlette.datastructures import Headers
from starlette.responses import JSONResponse
from starlette.types import ASGIApp, Receive, Scope, Send

WS_POLICY_VIOLATION = 1008


class HttpsRequiredMiddleware:
    """未加密連線只允許本機與容器內部的主機名稱，其他一律要求 HTTPS／WSS。"""

    def __init__(self, app: ASGIApp, plaintext_hosts: Collection[str]):
        self._app = app
        self._plaintext_hosts = frozenset(plaintext_hosts)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket") or self._is_allowed(scope):
            await self._app(scope, receive, send)
        elif scope["type"] == "http":
            await JSONResponse({"detail": "HTTPS required"}, status_code=403)(scope, receive, send)
        else:
            await send({"type": "websocket.close", "code": WS_POLICY_VIOLATION})

    def _is_allowed(self, scope: Scope) -> bool:
        if scope["scheme"] in ("https", "wss"):
            return True
        hosts = Headers(scope=scope).getlist("host")
        try:
            return len(hosts) == 1 and urlsplit(f"//{hosts[0]}").hostname in self._plaintext_hosts
        except ValueError:
            return False
