"""Explicit offline fixtures. No network, actual encryption, or send endpoint."""

import base64
import uuid
from urllib.parse import unquote

from client.application.browser import BrowserApplication
from client.config import ClientSettings
from client.domain.context import AccountScope
from client.storage import LocalDatabase, MessageRepository
from client.storage.database import DATABASE_FILENAME
from client.storage.conversations import ConversationRepository
from client.transport.http_client import HttpResponseError

DEMO_SERVER = "https://demo.invalid"
ALICE = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
BOB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
DEVICE = "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee"
PEER_DEVICE = "ffffffff-ffff-4fff-8fff-ffffffffffff"


class DemoRestClient:
    def __init__(self):
        self._users = {"alice": (ALICE, "demo1234"), "bob": (BOB, "demo1234")}
        self._tokens = {}

    async def request(self, method, path, *, token=None, json_body=None, params=None):
        if path in ("/login", "/register") and method == "POST":
            username, password = json_body["username"], json_body["password"]
            if path == "/register":
                if not 3 <= len(username) <= 64 or not 8 <= len(password) <= 128:
                    raise HttpResponseError(422, None, ())
                if username in self._users:
                    raise HttpResponseError(409, None, ())
                self._users[username] = (str(uuid.uuid4()), password)
                return {"id": self._users[username][0], "username": username}
            if username not in self._users or password != self._users[username][1]:
                raise HttpResponseError(401, None, ())
            access_token = "demo-" + str(uuid.uuid4())
            self._tokens[access_token] = self._users[username][0]
            return {"access_token": access_token, "token_type": "bearer"}
        if token not in self._tokens:
            raise HttpResponseError(401, None, ())
        if path == "/devices":
            owner = self._tokens[token]
            active_id = DEVICE if owner == ALICE else PEER_DEVICE
            old_id = str(uuid.uuid5(uuid.NAMESPACE_OID, owner + "-old"))
            return [dict(self._device(active_id, owner), status="active"),
                    dict(self._device(old_id, owner), status="revoked", name="舊裝置")]
        if path.startswith("/users/"):
            devices = path.endswith("/devices")
            username = unquote(path[len("/users/"):-len("/devices")] if devices else path[len("/users/"):])
            if username not in self._users:
                raise HttpResponseError(404, None, ())
            account_id = self._users[username][0]
            if devices:
                device_id = DEVICE if username == "alice" else PEER_DEVICE
                return [self._device(device_id, account_id)] if username in ("alice", "bob") else []
            return {"id": account_id, "username": username}
        raise HttpResponseError(404, None, ())

    def _device(self, device_id, user_id):
        return {"id": device_id, "user_id": user_id, "name": "展示裝置",
                "x25519_public_key": base64.b64encode(bytes(32)).decode(),
                "ed25519_public_key": base64.b64encode(bytes([1]) * 32).decode()}


def demo_application(directory):
    """Caller supplies a dedicated TemporaryDirectory, never a personal database."""
    settings = ClientSettings.from_env({}, rest_url=DEMO_SERVER, data_dir=str(directory))
    database = LocalDatabase(settings.data_dir / DATABASE_FILENAME)
    repository = MessageRepository(database, AccountScope(DEMO_SERVER, ALICE))
    repository.save_account("alice")
    repository.import_messages_atomic({
        "id": f"00000000-0000-4000-8000-{number:012x}", "type": "message", "version": 2,
        "sender_id": ALICE if number % 2 else BOB, "recipient_id": BOB if number % 2 else ALICE,
        "sender_device_id": DEVICE if number % 2 else PEER_DEVICE,
        "recipient_device_id": PEER_DEVICE if number % 2 else DEVICE,
        "ciphertext": "offline-fixture-not-encrypted-text", "nonce": "offline-fixture",
        "signature": "offline-fixture", "sequence": number,
        "session_id": "11111111-1111-4111-8111-111111111111",
        "created_at": f"2026-12-16T08:{number:02d}:00Z",
    } for number in range(1, 8))
    ConversationRepository(database, repository.scope).open_conversation(BOB, "bob")
    client = DemoRestClient()
    return BrowserApplication(settings, client_factory=lambda config: client, page_size=3)
