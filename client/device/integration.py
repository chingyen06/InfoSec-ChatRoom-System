"""Account-scoped dependencies for the application's existing messaging lifecycle."""

from client.application.context import LoginContext
from client.device.authentication import AuthenticationRejected, authenticate_device
from client.device.identity import DeviceError
from client.device.secure import SecureDeviceProvider
from client.device.trust_provider import TrustedHandshakeProvider
from client.device.trust_resolver import TrustResolver
from client.transport.websocket_backend import WebSocketFailure, connect_websocket
from client.transport.websocket_client import WebSocketTransport


class DeviceIntegration:
    """Supply a configured server ID and an independently initialized trust store."""

    def __init__(self, keys: SecureDeviceProvider, trust: TrustResolver, *, server_id: str):
        if (type(server_id) is not str or not 1 <= len(server_id) <= 64
                or not server_id.strip() or not server_id.isprintable()):
            raise DeviceError("Invalid server identifier")
        self.identity_provider = keys
        self.security_provider = TrustedHandshakeProvider(keys, trust)
        self._scope = trust.store.scope
        self._server_id = server_id

    def transport_factory(self, settings, *, event_sink=None):
        return _DeviceConnection(settings, event_sink, self.identity_provider, self._scope, self._server_id)


class _DeviceConnection(WebSocketTransport):
    """One login per transport. Every new socket must prove possession before use."""

    def __init__(self, settings, event_sink, keys, scope, server_id):
        super().__init__(settings, event_sink=event_sink, connector=self._authenticate)
        self._keys = keys
        self._scope = scope
        self._server_id = server_id
        self._origin = None

    async def connect(self, context):
        if (type(context) is not LoginContext or context.scope != self._scope or context.device_id is None
                or self._origin is not None and self._origin != context.stamp):
            raise WebSocketFailure("device_unavailable")
        self._origin = context.stamp
        await super().connect(context)

    async def _authenticate(self, url, **timeouts):
        try:
            identity = await self._keys.load_identity(self._scope)
            if identity is None or identity.device_id != self._origin.device_id:
                raise WebSocketFailure("device_unavailable")
            socket = await connect_websocket(url, **timeouts)
            await authenticate_device(socket, self._origin, identity, self._keys, server_id=self._server_id)
            return socket
        except AuthenticationRejected as error:
            if error.code == "device_revoked":
                raise WebSocketFailure("device_unavailable") from None
            raise WebSocketFailure("protocol") from None
        except DeviceError:
            raise WebSocketFailure("device_unavailable") from None
