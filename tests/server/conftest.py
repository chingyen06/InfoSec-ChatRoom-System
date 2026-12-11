import base64
import os
import uuid

import pytest
from fastapi.testclient import TestClient

from app.main import app


def b64(size: int) -> str:
    return base64.b64encode(os.urandom(size)).decode()


class Account:
    def __init__(self, client: TestClient, username: str):
        self.client = client
        self.username = username
        client.post("/register", json={"username": username, "password": "password123"})
        token = client.post("/login", json={"username": username, "password": "password123"}).json()["access_token"]
        self.token = token
        self.headers = {"Authorization": f"Bearer {token}"}
        self.id = client.get(f"/users/{username}", headers=self.headers).json()["id"]

    def register_device(self, name: str = "laptop") -> dict:
        body = {"name": name, "x25519_public_key": b64(32), "ed25519_public_key": b64(32)}
        response = self.client.post("/devices", json=body, headers=self.headers)
        assert response.status_code == 201, response.text
        return response.json()

    def ws(self, device_id: str | None = None):
        url = f"/ws?token={self.token}"
        if device_id:
            url += f"&device_id={device_id}"
        return self.client.websocket_connect(url)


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
