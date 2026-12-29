"""Opt-in TLS fault boundary; imports the real Server without editing its modules."""

import asyncio
from hashlib import sha256
import hmac
import os
import re
import time
from urllib.parse import parse_qs
from uuid import UUID

from starlette.requests import Request
from starlette.responses import JSONResponse


class Control:
    def __init__(self, secret):
        self.secret = secret
        self.http = {}
        self.upgrades = {}

    def reset(self):
        self.http.clear()
        self.upgrades.clear()

    async def endpoint(self, request: Request):
        if not hmac.compare_digest(request.headers.get("x-m2-control", ""), self.secret):
            return JSONResponse({"detail": "test control denied"}, status_code=403)
        if int(request.headers.get("content-length", "0")) > 4096:
            return JSONResponse({"detail": "test command too large"}, status_code=413)
        try:
            body = await request.json()
            operation = body["op"]
            if operation == "reset":
                self.reset()
                return JSONResponse({"reset": True})
            if operation == "http":
                path = body["path"]
                assert path == "/login/refresh" or re.fullmatch(r"/users/[a-zA-Z0-9_-]{3,64}/devices", path)
                digest = body.get("authorization_sha256", "")
                assert digest == "" or re.fullmatch(r"[0-9a-f]{64}", digest)
                assert len(self.http) < 16 or (path, digest) in self.http
                rule = self.rule(body)
                self.http[path, digest] = rule
                return JSONResponse({"configured": True})
            if operation == "upgrade":
                device = str(UUID(body["device_id"]))
                assert len(self.upgrades) < 16 or device in self.upgrades
                rule = self.rule(body)
                assert rule["status"] in (429, 503)
                self.upgrades[device] = rule
                return JSONResponse({"configured": True})
            if operation == "status":
                if "device_id" in body:
                    rule = self.upgrades[str(UUID(body["device_id"]))]
                else:
                    rule = self.http[body["path"], body.get("authorization_sha256", "")]
                return JSONResponse({"events": rule["events"], "active": rule["active"], "remaining": rule["count"]})
            if operation == "quota":
                from app.api.messages import frame_pacer
                from app.config import settings
                assert settings.ws_frames_per_second == 20 and settings.ws_frame_burst == 200
                count = body["reservations"]
                assert type(count) is int and 1 <= count <= 512
                key = UUID(body["user_id"]), UUID(body["device_id"])
                delay = 0.0
                for _ in range(count):
                    delay = frame_pacer.reserve(key)
                return JSONResponse({"last_delay": delay, "rate": settings.ws_frames_per_second,
                                     "burst": settings.ws_frame_burst, "reservations": count})
        except (AssertionError, KeyError, TypeError, ValueError):
            return JSONResponse({"detail": "invalid test command"}, status_code=400)
        return JSONResponse({"detail": "unknown test operation"}, status_code=400)

    @staticmethod
    def rule(body):
        count, status = body.get("count", 1), body.get("status", 503)
        delay, retry = body.get("delay", 0), body.get("retry_after", 0)
        assert type(count) is int and -1 <= count <= 64
        assert type(status) is int and status in (200, 429, 503)
        assert type(delay) in (int, float) and 0 <= delay <= 8
        assert type(retry) is int and 0 <= retry <= 60
        return {"count": count, "status": status, "delay": delay, "retry": retry, "events": [], "active": 0}


class FaultBoundary:
    def __init__(self, app, control):
        self.app, self.control = app, control

    async def __call__(self, scope, receive, send):
        rule = None
        if scope["type"] == "http":
            headers = dict(scope.get("headers", ()))
            digest = sha256(headers.get(b"authorization", b"")).hexdigest()
            rule = self.control.http.get((scope["path"], digest)) or self.control.http.get((scope["path"], ""))
        elif scope["type"] == "websocket":
            device = parse_qs(scope.get("query_string", b"").decode()).get("device_id", [""])[0]
            rule = self.control.upgrades.get(device)
        if rule is None:
            return await self.app(scope, receive, send)
        fault = rule["count"] != 0
        if rule["count"] > 0:
            rule["count"] -= 1
        status = rule["status"] if fault else 200
        rule["events"].append({"at": time.monotonic(), "status": status})
        del rule["events"][:-64]
        rule["active"] += 1
        try:
            if fault and rule["delay"]:
                await asyncio.sleep(rule["delay"])
            if status in (429, 503):
                headers = {"Retry-After": str(rule["retry"])} if rule["retry"] else {}
                if scope["type"] == "websocket":
                    assert "websocket.http.response" in scope.get("extensions", {})
                    await send({"type": "websocket.http.response.start", "status": status,
                                "headers": [(key.lower().encode(), value.encode()) for key, value in headers.items()]})
                    return await send({"type": "websocket.http.response.body", "body": b"disposable network fault"})
                return await JSONResponse({"detail": "disposable network fault"}, status_code=status,
                                          headers=headers)(scope, receive, send)
            return await self.app(scope, receive, send)
        finally:
            rule["active"] -= 1


def main():
    if (os.environ.get("M2_NETWORK_TLS_FIXTURE") != "1" or os.environ.get("POSTGRES_DB") != "recovery_gate"
            or os.environ.get("POSTGRES_HOST") != "db"
            or os.environ.get("M2_NETWORK_CONTROL") != "disposable-network-control-only"):
        raise SystemExit("Use only the disposable Member 2 network TLS stack")
    from app.main import app
    from tests.device.recovery_tls import main as serve_tls
    control = Control(os.environ["M2_NETWORK_CONTROL"])
    app.add_route("/_m2/network", control.endpoint, methods=["POST"])
    app.add_middleware(FaultBoundary, control=control)
    serve_tls()


if __name__ == "__main__":
    main()
