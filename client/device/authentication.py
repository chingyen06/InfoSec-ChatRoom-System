"""Authenticate one freshly opened device WebSocket before exposing it to messaging."""

import asyncio
from contextlib import suppress

from client.application.context import ContextStamp
from client.application.identity import DeviceIdentity
from client.crypto.serialization import encode_base64
from client.crypto.signature import SIGNATURE_LENGTH
from client.device._live import _Binding
from client.device.identity import DeviceError
from client.device.secure import SecureDeviceProvider
from client.protocol.canonical import canonical_json_bytes, strict_json_loads
from client.transport.websocket_backend import WebSocketFailure


_MAX_AUTH_FRAME_BYTES = 8192
_REJECTIONS = {"auth_required", "auth_failed", "challenge_expired", "invalid_message", "device_revoked"}


class AuthenticationRejected(DeviceError):
    """Only a known error code is exposed. Server details are untrusted."""

    def __init__(self, code="invalid_message"):
        self.code = code
        super().__init__("Device authentication failed", code)


def _data(raw, expected):
    if type(raw) is not str or len(raw) > _MAX_AUTH_FRAME_BYTES:
        raise AuthenticationRejected()
    try:
        if len(raw.encode("utf-8")) > _MAX_AUTH_FRAME_BYTES:
            raise AuthenticationRejected()
        frame = strict_json_loads(raw)
    except ValueError:
        raise AuthenticationRejected() from None
    if type(frame.get("v")) is not int or frame["v"] != 1:
        raise AuthenticationRejected()
    if frame.get("type") == "error":
        code = frame.get("code")
        if type(code) is str and code in _REJECTIONS:
            raise AuthenticationRejected(code)
        raise AuthenticationRejected()
    if (set(frame) != {"v", "type", "data"} or frame["type"] != expected
            or type(frame["data"]) is not dict):
        raise AuthenticationRejected()
    return frame["data"]


async def authenticate_device(socket, context: ContextStamp, identity: DeviceIdentity,
                              provider: SecureDeviceProvider, *, server_id: str) -> str:
    """Run once per connection, before starting other readers or writers.

    The caller supplies the active login stamp and the configured server ID for
    its verified endpoint. Return the confirmed connection UUID, or close on failure.
    """
    accepted = False
    try:
        if (type(context) is not ContextStamp or type(identity) is not DeviceIdentity
                or context.scope != identity.scope or context.device_id != identity.device_id):
            raise AuthenticationRejected("auth_failed")
        binding = _Binding(provider._root, identity) if isinstance(provider, SecureDeviceProvider) else None
        if binding is not None:
            provider._authenticated = None
        async with asyncio.timeout(65):
            challenge = _data(await socket.recv(), "auth_challenge")
            connection_id = challenge.get("connection_id")
            signature = await provider.sign_device_challenge(
                identity, canonical_json_bytes(challenge), connection_id=connection_id, server_id=server_id,
            )
            if (type(signature) is not bytes or len(signature) != SIGNATURE_LENGTH
                    or binding is not None and binding.stopped.is_set()):
                raise AuthenticationRejected("auth_failed")
            proof = {"challenge_id": challenge["challenge_id"], "signature": encode_base64(signature)}
            await socket.send(canonical_json_bytes({"v": 1, "type": "auth_proof", "data": proof}).decode("ascii"))
            result = _data(await socket.recv(), "auth_ok")
            if (result != {"device_id": identity.device_id, "connection_id": connection_id}
                    or binding is not None and binding.stopped.is_set()):
                raise AuthenticationRejected("auth_failed")
            if binding is not None:
                # Another process can revoke the device while auth_ok is in flight.
                if await provider.load_identity(identity.scope) != identity or binding.stopped.is_set():
                    raise AuthenticationRejected("auth_failed")
                provider._authenticated = (context, binding, server_id, connection_id)
            accepted = True
            return connection_id
    except (AuthenticationRejected, WebSocketFailure) as error:
        unavailable = (error.code == "device_revoked" if isinstance(error, AuthenticationRejected)
                       else error.close_code == 4403)
        if unavailable and isinstance(provider, SecureDeviceProvider):
            await provider.suspend(identity)
        raise
    finally:
        if not accepted:
            with suppress(Exception):
                await asyncio.wait_for(socket.close(), timeout=5)
