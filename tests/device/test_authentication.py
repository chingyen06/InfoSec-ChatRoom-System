import asyncio
import json
import os
from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.context import ContextStamp
from client.application.identity import DeviceIdentity
from client.crypto.serialization import decode_base64
from client.device import _possession as possession
from client.device._possession import DeviceChallenge, InvalidChallenge
from client.device.authentication import AuthenticationRejected, authenticate_device
from client.device.secure import SecureDeviceProvider
from client.domain.context import AccountScope


class Socket:
    def __init__(self, *frames):
        self.frames = iter(frames)
        self.sent = []
        self.closed = False

    async def recv(self):
        return next(self.frames)

    async def send(self, frame):
        assert type(frame) is str
        self.sent.append(json.loads(frame))

    async def close(self):
        self.closed = True


@pytest.fixture
def binding(monkeypatch):
    monkeypatch.setattr(possession, "time", lambda: 1000)
    scope = AccountScope("https://chat.test", uuid4())
    context = ContextStamp(scope, uuid4(), uuid4())
    identity = DeviceIdentity(scope, context.device_id, "x", "e")
    return context, identity


def challenge_frame(identity):
    challenge = DeviceChallenge(identity.scope, identity.device_id, str(uuid4()), os.urandom(32),
                                1000, 1060, "srv", str(uuid4()))
    return {"v": 1, "type": "auth_challenge", "data": json.loads(challenge.encode())}


def test_real_provider_noncanonical_frame_order_and_reconnect(vault_root, binding):
    context, _ = binding
    secret = os.urandom(32)
    provider = SecureDeviceProvider(vault_root, lambda _: secret)
    material = asyncio.run(provider.provision(context.scope, "test"))
    identity = asyncio.run(provider.bind_device(material, context.device_id))
    signatures = set()
    for _ in range(2):
        frame = challenge_frame(identity)
        frame["data"] = dict(reversed(list(frame["data"].items())))
        connection = frame["data"]["connection_id"]
        ok = {"v": 1, "type": "auth_ok", "data": {"device_id": identity.device_id, "connection_id": connection}}
        socket = Socket(json.dumps(frame, indent=2), json.dumps(ok))
        assert asyncio.run(authenticate_device(socket, context, identity, provider, server_id="srv")) == connection
        assert not socket.closed
        proof, = socket.sent
        assert set(proof) == {"v", "type", "data"} and proof["v"] == 1 and proof["type"] == "auth_proof"
        assert set(proof["data"]) == {"challenge_id", "signature"}
        assert proof["data"]["challenge_id"] == frame["data"]["challenge_id"]
        signature = decode_base64(proof["data"]["signature"])
        assert len(signature) == 64
        signatures.add(signature)
    assert len(signatures) == 2


@pytest.mark.parametrize("case", ["oversize", "binary", "extra", "duplicate", "bool", "wrong_frame", "wrong_server",
                                  "wrong_url", "wrong_account", "wrong_device", "missing_connection"])
def test_reject_before_unlock(case, binding, vault_root):
    context, identity = binding
    frame = challenge_frame(identity)
    if case == "extra":
        frame["unknown"] = 1
    elif case == "bool":
        frame["v"] = True
    elif case == "wrong_frame":
        frame["type"] = "auth_ok"
    elif case == "wrong_server":
        frame["data"]["server_id"] = "foreign"
    elif case == "wrong_url":
        context = replace(context, scope=replace(context.scope, server_url="https://other.test"))
    elif case == "wrong_account":
        context = replace(context, scope=replace(context.scope, account_id=uuid4()))
    elif case == "wrong_device":
        context = replace(context, device_id=uuid4())
    elif case == "missing_connection":
        del frame["data"]["connection_id"]
    raw = json.dumps(frame)
    if case == "oversize":
        raw += " " * 8192
    elif case == "binary":
        raw = raw.encode()
    elif case == "duplicate":
        raw = '{"v":1,' + raw[1:]
    socket = Socket(raw)
    provider = SecureDeviceProvider(vault_root, lambda _: pytest.fail("unexpected unlock"))
    with pytest.raises((AuthenticationRejected, InvalidChallenge)):
        asyncio.run(authenticate_device(socket, context, identity, provider, server_id="srv"))
    assert socket.closed and not socket.sent


@pytest.mark.parametrize("case", ["wrong_connection", "wrong_device", "extra", "wrong_frame", "device_revoked",
                                  "auth_failed", "challenge_expired", "unknown"])
def test_reject_incorrect_result_and_hide_server_detail(binding, case):
    context, identity = binding
    frame = challenge_frame(identity)
    data = {"device_id": identity.device_id, "connection_id": frame["data"]["connection_id"]}
    result = {"v": 1, "type": "auth_ok", "data": data}
    if case == "wrong_connection":
        data["connection_id"] = str(uuid4())
    elif case == "wrong_device":
        data["device_id"] = str(uuid4())
    elif case == "extra":
        data["extra"] = True
    elif case == "wrong_frame":
        result = frame
    else:
        result = {"v": 1, "type": "error", "code": case, "detail": "untrusted detail"}

    class StubSigner:
        async def sign_device_challenge(self, *args, **kwargs):
            return os.urandom(64)

    socket = Socket(json.dumps(frame), json.dumps(result))
    with pytest.raises(AuthenticationRejected) as error:
        asyncio.run(authenticate_device(socket, context, identity, StubSigner(), server_id="srv"))
    assert socket.closed and len(socket.sent) == 1
    assert "untrusted detail" not in repr(error.value)
    if case in ("device_revoked", "auth_failed", "challenge_expired"):
        assert error.value.code == case
