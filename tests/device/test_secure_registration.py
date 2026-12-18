import asyncio
import os
from uuid import uuid4

from client.application.auth import AuthService
from client.application.device_initialization import DeviceInitializationService, DeviceInitStatus
from client.config import ClientSettings
from client.device.secure import SecureDeviceProvider
from client.storage import LocalDatabase
from tests.client.test_auth import FakeRestClient, SERVER, default_handler


def test_registration_then_restart_without_reposting(vault_root):
    async def scenario():
        devices = []
        secret = os.urandom(32)
        settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=str(vault_root))
        database = LocalDatabase(vault_root / "client.sqlite3")

        async def handle(method, path, kwargs):
            if path != "/devices":
                return await default_handler(method, path, kwargs)
            if method == "POST":
                body = kwargs["json_body"]
                assert set(body) == {"name", "x25519_public_key", "ed25519_public_key"}
                devices.append(dict(body, id=str(uuid4()), user_id=scope.account_id, status="active"))
                return devices[-1]
            return list(devices)

        auth = AuthService(settings, client_factory=lambda _: FakeRestClient(handle))
        try:
            scope = (await auth.login("alice", "password")).context.scope
            provider = SecureDeviceProvider(vault_root, lambda _: secret)
            await provider.provision(scope, "test")
            for current in (provider, SecureDeviceProvider(vault_root, lambda _: secret)):
                result = await DeviceInitializationService(auth, database, current).initialize()
                assert result.value.status == DeviceInitStatus.READY
                assert result.context.device_id == devices[0]["id"]
            assert len(devices) == 1
        finally:
            auth.logout()

    asyncio.run(scenario())
