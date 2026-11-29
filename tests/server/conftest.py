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


def envelope(recipient: Account, recipient_device: dict, sequence: int = 1, **overrides) -> dict:
    data = {
        "version": 2,
        "recipient_id": recipient.id,
        "recipient_device_id": recipient_device["id"],
        "ciphertext": b64(48),
        "nonce": b64(12),
        "sequence": sequence,
        "signature": b64(64),
    }
    data.update(overrides)
    return {"v": 1, "type": "message", "data": data}
