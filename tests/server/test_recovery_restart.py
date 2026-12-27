import json
import socket
import subprocess
import sys
import time
from contextlib import contextmanager

import httpx
import pytest
from websockets.sync.client import connect

from tests.server.conftest import Account
from tests.server.recovery_fixtures import SignedDelivery, enroll


class LiveWebSocket:
    def __init__(self, connection):
        self._connection = connection

    def receive_json(self) -> dict:
        return json.loads(self._connection.recv(timeout=10))

    def send_json(self, data: dict) -> None:
        self._connection.send(json.dumps(data))


class LiveServer(httpx.Client):
    """獨立行程的 Server；`restart` 強制終止後以相同資料庫重新啟動。"""

    def __init__(self):
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            self._port = probe.getsockname()[1]
        super().__init__(base_url=f"http://127.0.0.1:{self._port}", trust_env=False, timeout=10)
        self._start()

    def _start(self) -> None:
        command = [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(self._port)]
        self._process = subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline and self._process.poll() is None:
            try:
                self.get("/health").raise_for_status()
                return
            except httpx.TransportError:
                time.sleep(0.1)
        self.stop()
        pytest.fail("server did not start")

    def stop(self) -> None:
        self._process.kill()
        self._process.wait()

    def restart(self) -> None:
        self.stop()
        self._start()

    @contextmanager
    def websocket_connect(self, url: str):
        with connect(f"ws://127.0.0.1:{self._port}{url}") as connection:
            yield LiveWebSocket(connection)


@pytest.fixture
def server():
    live = LiveServer()
    try:
        yield live
    finally:
        live.stop()
        live.close()


def test_transfer_state_survives_restart(server):
    account = Account(server, f"r{time.time_ns()}")
    source, target, third = (enroll(account, name) for name in ("source", "target", "third"))
    active, cancelled, early = (SignedDelivery(source, target) for _ in range(3))
    with source.online():
        assert source.post(active).status_code == source.post(cancelled).status_code == 200
        assert source.delete(cancelled.grant_id).status_code == 204
        assert source.delete(early.grant_id).status_code == 204

    server.restart()

    assert target.get(active.grant_id).status_code == 403, "重啟後必須重新完成裝置認證"
    with source.online(), target.online(), third.online():
        assert target.get(active.grant_id).json() == active.body()
        assert source.post(active).json() == {"ref": active.ref}
        conflicting = SignedDelivery(source, target, grant_id=active.grant_id)
        assert source.post(conflicting).status_code == 409
        assert third.get(active.grant_id).status_code == 403
        assert target.get(cancelled.grant_id).status_code == 410
        assert source.post(cancelled).status_code == source.post(early).status_code == 410
