import base64
import hashlib
import json
import os
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.config import settings
from tests.server.conftest import Account, new_session_id

# 以下線路格式刻意不匯入 server 程式碼，獨立重現 Member 3 的契約。
TARGET_DOMAIN = b"InfoSec-ChatRoom/recovery/v1/target-possession\x00"
SOURCE_DOMAIN = b"InfoSec-ChatRoom/recovery/v1/source-grant\x00"
PACKET_DOMAIN = b"InfoSec-ChatRoom/transfer/v1/signature\x00"


def canonical(data: dict) -> bytes:
    return json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def b64encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def sign(key: Ed25519PrivateKey, message: bytes) -> str:
    return b64encode(key.sign(message))


def fingerprint(algorithm: bytes, public_key: str) -> str:
    return sha256_hex(
        b"InfoSec-ChatRoom/v1/public-key-fingerprint\x00" + algorithm + b"\x00" + base64.b64decode(public_key)
    )


def pins(device: dict) -> dict:
    return {
        "x25519": fingerprint(b"X25519", device["x25519_public_key"]),
        "ed25519": fingerprint(b"Ed25519", device["ed25519_public_key"]),
    }


@dataclass
class RecoveryDevice:
    account: Account
    info: dict
    token: str

    @property
    def id(self) -> str:
        return self.info["id"]

    @property
    def key(self) -> Ed25519PrivateKey:
        return self.account.private_keys[self.id]

    @contextmanager
    def online(self):
        with self.account.ws_raw(self.id, token=self.token) as websocket:
            self.account.authenticate(websocket, self.id)
            yield websocket

    def call(self, method: str, grant_id: str, **kwargs):
        return self.account.client.request(
            method,
            f"/recovery/transfers/{grant_id}",
            headers={"Authorization": f"Bearer {self.token}"},
            **kwargs,
        )

    def post(self, delivery: "SignedDelivery"):
        return self.call("POST", delivery.grant_id, json=delivery.body())

    def get(self, grant_id: str):
        return self.call("GET", grant_id)

    def delete(self, grant_id: str):
        return self.call("DELETE", grant_id)


def enroll(account: Account, name: str) -> RecoveryDevice:
    """每台裝置各自登入，取得專屬 token。"""
    credentials = {"username": account.username, "password": "password123"}
    token = account.client.post("/login", json=credentials).json()["access_token"]
    return RecoveryDevice(account, account.register_device(name), token)


class SignedDelivery:
    """由來源與目標裝置簽署的完整移轉內容；`overrides` 在簽署前覆寫 terms。"""

    def __init__(self, source: RecoveryDevice, target: RecoveryDevice, /, snapshot: bytes | None = None, **overrides):
        self.source, self.target = source, target
        self.snapshot = os.urandom(256) if snapshot is None else snapshot
        now = int(time.time())
        self.terms = {
            "domain": "InfoSec-ChatRoom/recovery/v1",
            "version": 1,
            "purpose": "single-backup-restore",
            "backup_purpose": "backup-snapshot",
            "archive_purpose": "archive",
            "scope": {"server_url": "https://chat.test", "account_id": source.account.id},
            "server_id": settings.server_id,
            "request_id": new_session_id(),
            "grant_id": new_session_id(),
            "source_device": source.id,
            "target_device": target.id,
            "source": pins(source.info),
            "target": pins(target.info),
            "authority_id": str(uuid.uuid4()),
            "backup_ref": "one.enc",
            "backup_id": str(uuid.uuid4()),
            "backup_digest": sha256_hex(self.snapshot),
            "backup_key": os.urandom(16).hex(),
            "archive_keys": [],
            "challenge": b64encode(os.urandom(32)),
            "issued": now,
            "expires": now + 300,
        }
        self.terms.update(overrides)
        self.sign()

    @property
    def grant_id(self) -> str:
        return self.terms["grant_id"]

    @property
    def ref(self) -> str:
        return sha256_hex(self.grant)

    def sign(self, source_key: Ed25519PrivateKey | None = None, target_key: Ed25519PrivateKey | None = None) -> None:
        target_signature = sign(target_key or self.target.key, TARGET_DOMAIN + canonical(self.terms))
        proof = {"terms": self.terms, "target_signature": target_signature}
        source_signature = sign(source_key or self.source.key, SOURCE_DOMAIN + canonical(proof))
        self.grant = canonical({**proof, "source_signature": source_signature})
        self.seal()

    def seal(self, key: Ed25519PrivateKey | None = None, ciphertext: bytes | None = None, **metadata) -> None:
        body = {
            "metadata": {
                "version": 1,
                "suite": "0020/0001/0001",
                "terms": self.terms,
                "grant": self.ref,
                **metadata,
            },
            "ciphertext": b64encode(ciphertext or os.urandom(80 + 32 * len(self.terms["archive_keys"]))),
        }
        self.packet = canonical({**body, "signature": sign(key or self.source.key, PACKET_DOMAIN + canonical(body))})

    def body(self, **overrides: bytes) -> dict:
        fields = {"grant": self.grant, "packet": self.packet, "snapshot": self.snapshot, **overrides}
        return {name: b64encode(raw) for name, raw in fields.items()}
