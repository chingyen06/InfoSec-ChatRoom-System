"""Only REST is substituted; keys, encrypted files and P2 initialization are real."""

from pathlib import Path

from client.application.browser import BrowserApplication
from client.config import ClientSettings
from client.integrations.device_keys import DeviceKeyAccess
from tests.client.test_auth import FakeRestClient, default_handler
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, SERVER

SECRET = b"dedicated-device-unlock-fixture"


class DeviceRest(FakeRestClient):
    def __init__(self):
        super().__init__(self.respond)
        self.devices = []
        self.registrations = 0

    async def respond(self, method, path, kwargs):
        owner = BOB if kwargs.get("token", "").endswith("bob") else ALICE
        if path == "/devices":
            if method == "GET":
                return [dict(item) for item in self.devices if item["user_id"] == owner]
            if method == "POST":
                self.registrations += 1
                result = dict(kwargs["json_body"], id=DEVICE, user_id=owner, status="active")
                self.devices.append(result)
                return result
        return await default_handler(method, path, kwargs)


def device_key_application(directory, rest=None):
    settings = ClientSettings.from_env({}, rest_url=SERVER, data_dir=str(directory))
    rest = rest or DeviceRest()
    access = DeviceKeyAccess(Path(directory) / "device-keys")
    app = BrowserApplication(settings, client_factory=lambda _: rest, device_key_access=access)
    return app, access, rest
