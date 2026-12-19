import asyncio
import json
from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.context import LoginContext
from client.config import ClientSettings
from client.device.identity import DeviceError
from client.device.integration import DeviceIntegration
from client.device.secure import SecureDeviceProvider
from client.device.trust_resolver import TrustResolver
from client.device.trust_store import TrustStore
from client.domain.context import AccountScope
from client.protocol import ProtocolError, ReplayRejectedError
from client.transport.websocket_backend import WebSocketFailure
from tests.device.test_trust_provider import devices
from tests.protocol.test_messaging_adapter import connect, corrupt


def test_transport_rejects_unbound_changed_or_missing_identity_before_network(vault_root, monkeypatch):
    scope = AccountScope("https://chat.test", uuid4())
    settings = ClientSettings.from_env({}, rest_url=scope.server_url, data_dir=str(vault_root))
    keys = SecureDeviceProvider(vault_root, lambda _: None)
    trust = TrustResolver(TrustStore(vault_root, scope, lambda _: None))
    for invalid in ("", " ", "x" * 65, None):
        with pytest.raises(DeviceError):
            DeviceIntegration(keys, trust, server_id=invalid)
    services = DeviceIntegration(keys, trust, server_id="configured")
    transport = services.transport_factory(settings)
    monkeypatch.setattr("client.device.integration.connect_websocket", lambda *a, **kw: pytest.fail("opened socket"))
    login = LoginContext(scope, "test", device_id=uuid4())

    async def exercise():
        for context in (replace(login, device_id=None), replace(login, scope=replace(scope, account_id=uuid4())),
                        replace(login, scope=replace(scope, server_url="https://other.test")),
                        login, replace(login, login_id=uuid4())):
            with pytest.raises(WebSocketFailure) as error:
                await transport.connect(context)
            assert error.value.kind == "device_unavailable" and not error.value.retryable
        await transport.close()

    asyncio.run(exercise())


def test_trusted_sessions_reject_tampering_before_advancing_replay_state(devices):
    a, b = devices
    a.approve(b)
    b.approve(a)
    sid = connect(a, b)
    for sender, recipient in ((a, b), (b, a)):
        raw = sender.send(recipient, sid=sid)
        for field in ("version", "session_id", "sender_id", "recipient_id", "sender_device_id",
                      "recipient_device_id", "sequence", "signature", "nonce", "ciphertext"):
            frame = json.loads(raw)
            data = frame["data"]
            if field in ("signature", "nonce", "ciphertext"):
                corrupt(data, field)
            elif field == "version":
                data[field] = 1
            elif field == "sequence":
                data[field] += 1
            else:
                data[field] = str(uuid4())
            with pytest.raises(ProtocolError):
                recipient.api.receive_frame(json.dumps(frame))
        assert recipient.api.receive_frame(raw).plaintext == b"private-text"
        replay = json.loads(raw)
        replay["data"].update(id=str(uuid4()), created_at="different")
        with pytest.raises(ReplayRejectedError):
            recipient.api.receive_frame(json.dumps(replay))
        next_message = recipient.api.receive_frame(sender.send(recipient, sid=sid))
        assert next_message.header.sequence == 2
