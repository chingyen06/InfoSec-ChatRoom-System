import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

from app.main import app

REMOTE_HOSTS = ["192.168.1.20:8000", "chat.example.com", "localhost.example.com", "localhost@chat.example.com", "[::1", ""]
CREDENTIALS = {"username": "someone", "password": "password123"}


@pytest.mark.parametrize("host", REMOTE_HOSTS)
def test_remote_plaintext_request_is_rejected(client, host):
    response = client.post("/login", json=CREDENTIALS, headers={"Host": host})
    assert (response.status_code, response.json()) == (403, {"detail": "HTTPS required"})


def test_remote_plaintext_websocket_is_rejected(make_account, client):
    alice = make_account()
    with pytest.raises(WebSocketDisconnect) as closed:
        with client.websocket_connect(f"/ws?token={alice.token}", headers={"Host": "chat.example.com"}):
            pass
    assert closed.value.code == 1008


def test_local_plaintext_request_is_allowed(client):
    for host in ("localhost:8000", "127.0.0.1:8000", "LOCALHOST"):
        assert client.get("/health", headers={"Host": host}).status_code == 200


def test_remote_https_request_is_allowed(client):
    remote = TestClient(app, base_url="https://chat.example.com")
    assert remote.post("/login", json=CREDENTIALS).status_code == 401
