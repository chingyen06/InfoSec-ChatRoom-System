import base64
import json
import os
import uuid
from contextlib import contextmanager

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from fastapi.testclient import TestClient

os.environ["HTTP_ALLOWED_HOSTS"] = "testserver,localhost,127.0.0.1"
os.environ["AUTH_REQUESTS_PER_MINUTE"] = "100000"

from app.main import app  # noqa: E402


def b64(size: int) -> str:
    return base64.b64encode(os.urandom(size)).decode()


# 以下簽署規格刻意不匯入 server 程式碼，獨立重現契約，確保 docs/API.md 的規格可被實作。
AUTH_SIGNATURE_DOMAIN = b"InfoSec-ChatRoom/v2/device-auth/signature\x00"


def auth_signing_input(frame_data: dict) -> bytes:
    canonical = json.dumps(frame_data, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)
    return AUTH_SIGNATURE_DOMAIN + canonical.encode("ascii")


def sign_auth(private_key: Ed25519PrivateKey, frame_data: dict) -> str:
    return base64.b64encode(private_key.sign(auth_signing_input(frame_data))).decode()


def public_key_b64(private_key: Ed25519PrivateKey) -> str:
    return base64.b64encode(private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)).decode()


class Account:
    def __init__(self, client: TestClient, username: str):
        self.client = client
        self.username = username
        client.post("/register", json={"username": username, "password": "password123"})
        token = client.post("/login", json={"username": username, "password": "password123"}).json()["access_token"]
        self.token = token
        self.headers = {"Authorization": f"Bearer {token}"}
        self.id = client.get(f"/users/{username}", headers=self.headers).json()["id"]
        self.private_keys: dict[str, Ed25519PrivateKey] = {}

    def register_device(self, name: str = "laptop") -> dict:
        private_key = Ed25519PrivateKey.generate()
        body = {"name": name, "x25519_public_key": b64(32), "ed25519_public_key": public_key_b64(private_key)}
        response = self.client.post("/devices", json=body, headers=self.headers)
        assert response.status_code == 201, response.text
        device = response.json()
        self.private_keys[device["id"]] = private_key
        return device

    def ws_raw(self, device_id: str | None = None, token: str | None = None):
        """不做裝置認證的原始連線，供測試未認證與攻擊情境。"""
        url = f"/ws?token={token or self.token}"
        if device_id:
            url += f"&device_id={device_id}"
        return self.client.websocket_connect(url)

    def authenticate(self, websocket, device_id: str) -> dict:
        """依 docs/API.md 的流程完成 Challenge-Response，回傳 `auth_ok` frame。"""
        challenge = websocket.receive_json()
        assert challenge["type"] == "auth_challenge", challenge
        signature = sign_auth(self.private_keys[device_id], challenge["data"])
        websocket.send_json(
            {"v": 1, "type": "auth_proof", "data": {"challenge_id": challenge["data"]["challenge_id"], "signature": signature}}
        )
        result = websocket.receive_json()
        assert result["type"] == "auth_ok", result
        return result

    @contextmanager
    def ws(self, device_id: str | None = None):
        """已完成裝置認證的連線；沒有 device_id 時不做裝置認證。"""
        with self.ws_raw(device_id) as websocket:
            if device_id in self.private_keys:
                self.authenticate(websocket, device_id)
            yield websocket


@pytest.fixture(scope="session")
def client():
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def make_account(client):
    def factory() -> Account:
        return Account(client, f"u{uuid.uuid4().hex[:12]}")

    return factory


def new_session_id() -> str:
    return str(uuid.uuid4())


def envelope(
    recipient: Account, recipient_device: dict, sequence: int = 1, session_id: str | None = None, **overrides
) -> dict:
    data = {
        "version": 2,
        "session_id": session_id or new_session_id(),
        "recipient_id": recipient.id,
        "recipient_device_id": recipient_device["id"],
        "ciphertext": b64(48),
        "nonce": b64(12),
        "sequence": sequence,
        "signature": b64(64),
    }
    data.update(overrides)
    return {"v": 1, "type": "message", "data": data}


def handshake(
    kind: str,
    session_id: str,
    initiator: Account,
    initiator_device: dict,
    responder: Account,
    responder_device: dict,
    **overrides,
) -> dict:
    payload = {
        "version": 2,
        "type": kind,
        "session_id": session_id,
        "initiator_user_id": initiator.id,
        "initiator_device_id": initiator_device["id"],
        "responder_user_id": responder.id,
        "responder_device_id": responder_device["id"],
        "ephemeral_public_key": b64(32),
        "init_hash": None if kind == "init" else b64(32),
        "signature": b64(64),
    }
    payload.update(overrides)
    return payload


def confirmation(session_id: str, role: str, **overrides) -> dict:
    payload = {
        "version": 2,
        "type": "confirmation",
        "session_id": session_id,
        "role": role,
        "transcript_hash": b64(32),
        "proof": b64(32),
    }
    payload.update(overrides)
    return payload


def key_exchange(recipient: Account, recipient_device: dict, payload: dict) -> dict:
    return {
        "v": 1,
        "type": "key_exchange",
        "data": {"recipient_id": recipient.id, "recipient_device_id": recipient_device["id"], "payload": payload},
    }


def non_canonical_base64(value: str) -> str:
    """把 padding 前最後一個字元的未使用位元設為 1，解碼結果相同但非正規格式。"""
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    body = value.rstrip("=")
    padding = value[len(body):]
    last = alphabet.index(body[-1]) | (0b1111 if padding == "==" else 0b11)
    return body[:-1] + alphabet[last] + padding
