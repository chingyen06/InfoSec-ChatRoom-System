"""Actual stdlib HTTP transport against a container-loopback fixture endpoint."""

import asyncio
import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from client.application.auth import AuthService
from client.application.recent_history import RecentHistoryService
from client.config import ClientSettings
from client.storage.database import LocalDatabase
from tests.client.test_messages import ALICE, BOB
from tests.client.test_recent_history import historical
from tests.client.test_schema_v2 import PEER_DEVICE, SESSION


class RecentHistoryHttpTests(unittest.IsolatedAsyncioTestCase):
    async def test_real_http_request_uses_bearer_and_documented_query_under_configured_base_path(self):
        requests = []
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def reply(self, payload, status=200):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.reply({"access_token": "fixture-http-token", "token_type": "bearer"})

            def do_GET(self):
                parsed = urlsplit(self.path)
                if parsed.path == "/api/users/alice":
                    self.reply({"id": ALICE, "username": "alice"})
                elif parsed.path == "/api/messages":
                    requests.append((parsed.path, parse_qs(parsed.query), self.headers.get("Authorization")))
                    self.reply([historical(1)])
                else:
                    self.reply({"detail": "not found"}, 404)

        server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.01), daemon=True)
        thread.start()
        temporary = tempfile.TemporaryDirectory(prefix="m2-recent-http-")
        settings = ClientSettings.from_env({}, rest_url=f"http://127.0.0.1:{server.server_port}/api", data_dir=temporary.name)
        auth = AuthService(settings)
        service = RecentHistoryService(auth, LocalDatabase(Path(temporary.name) / "history.sqlite3"))
        try:
            await auth.login("alice", "fixture-password")
            result = await service.refresh(BOB, device_id=PEER_DEVICE, session_id=SESSION)
            self.assertEqual(requests, [("/api/messages", {"peer_id": [BOB], "device_id": [PEER_DEVICE],
                                                          "session_id": [SESSION], "type": ["message"]}, "Bearer fixture-http-token")])
            self.assertEqual((result.value.inserted, result.value.is_complete_history), (1, False))
        finally:
            auth.logout()
            await service.close()
            await asyncio.to_thread(server.shutdown)
            server.server_close()
            thread.join(1)
            temporary.cleanup()
