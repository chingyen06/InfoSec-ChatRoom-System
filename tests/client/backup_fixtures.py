"""Temporary backup keys and REST fixtures for P2 tests only."""

from client.application.browser import BrowserApplication
from client.config import ClientSettings
from client.domain.context import AccountScope
from client.recovery.adapters.aesgcm_cipher import InMemoryDemoKeyProvider
from client.storage.messages import MessageRepository
from tests.client.test_auth import FakeRestClient, default_handler
from tests.client.test_device_initialization import MemoryProvider
from tests.client.test_messages import ALICE, message_out
from tests.client.test_schema_v2 import DEVICE, SERVER, SESSION


class FixtureBackupSecurity:
    def __init__(self):
        self.keys = InMemoryDemoKeyProvider()
        self.calls = []
        self.scope = AccountScope(SERVER, ALICE)
        self.keys.create_ephemeral_key(ALICE, "test-backup-key")

    async def backup_keys(self, context):
        self.calls.append(context)
        return self.keys if context.scope == self.scope and context.device_id == DEVICE else None


def backup_application(directory, *, configured=True):
    settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=str(directory))
    identity = MemoryProvider(AccountScope(SERVER, ALICE))
    security = FixtureBackupSecurity()
    async def handler(method, path, kwargs):
        if path == "/devices":
            return [{"id": DEVICE, "user_id": ALICE, "name": "fixture-device", "status": "active",
                     "x25519_public_key": identity.material.x25519_public_key,
                     "ed25519_public_key": identity.material.ed25519_public_key}]
        return await default_handler(method, path, kwargs)
    app = BrowserApplication(settings, client_factory=lambda config: FakeRestClient(handler),
        identity_provider=identity, backup_security_provider=security if configured else None)
    app.fixture_backup_security = security
    repository = MessageRepository(app._database, AccountScope(SERVER, ALICE))
    repository.save_account("alice")
    repository.save_message(message_out(session_id=SESSION))
    return app
