"""Normal UI composition; offline demo and test providers never enter this factory."""

from client.application.browser import BrowserApplication
from client.device.backup_provider import DeviceBackupSecurityProvider
from client.integrations.device_keys import DeviceKeyAccess
from client.integrations.device_runtime import DeviceRuntime


def formal_application(settings, *, server_id="infosec-chatroom", client_factory=None, endpoints=None):
    access = DeviceKeyAccess(settings.data_dir / "device-keys")
    services = DeviceRuntime(access, {settings.rest_url: server_id} if endpoints is None else endpoints)

    def authorized(context):
        return app._auth.accepts(context) and services.policy.allowed(context)

    app = BrowserApplication(settings, client_factory=client_factory,
        backup_security_provider=DeviceBackupSecurityProvider(access, authorized=authorized),
        identity_provider=services.identity_provider, security_provider=services.security_provider,
        transport_factory=services.transport_factory, device_key_access=access, device_integrations=services)
    return app
