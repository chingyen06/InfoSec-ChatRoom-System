import os
from dataclasses import replace
from uuid import uuid4

import pytest

from client.device import _possession as possession
from client.device._possession import DeviceChallenge, InvalidChallenge
from client.domain.context import AccountScope
from client.protocol.canonical import canonical_json_bytes, strict_json_loads
from client.protocol.constants import HANDSHAKE_INIT_DOMAIN, HANDSHAKE_RESPONSE_DOMAIN, SIGNATURE_DOMAIN


@pytest.fixture
def challenge(monkeypatch):
    monkeypatch.setattr(possession, "time", lambda: 1000)
    return DeviceChallenge(AccountScope("https://chat.test", uuid4()), str(uuid4()), str(uuid4()),
                           os.urandom(32), 1000, 1060, "srv", str(uuid4()))


def parse(raw, expected):
    return DeviceChallenge.parse(raw, expected.scope, expected.device_id, expected.connection_id,
                                 server_id=expected.server_id)


def test_canonical_challenge_and_domain(challenge):
    raw = challenge.encode()
    assert parse(raw, challenge) == challenge
    signed = challenge.signing_input()
    assert signed == b"InfoSec-ChatRoom/v2/device-auth/signature\x00" + raw
    assert not signed.startswith((HANDSHAKE_INIT_DOMAIN, HANDSHAKE_RESPONSE_DOMAIN, SIGNATURE_DOMAIN))
    assert challenge.device_id not in repr(challenge)


@pytest.mark.parametrize("field,value", [
    ("version", True), ("version", 1), ("purpose", "login"), ("server_url", "https://chat.test/"),
    ("server_id", "other"), ("challenge_id", "not-a-uuid"), ("challenge_id", "AAAAAAAA-1111-4111-8111-111111111111"),
    ("challenge_id", "11111111-1111-1111-8111-111111111111"),
    ("account_id", str(uuid4())), ("device_id", str(uuid4())), ("connection_id", str(uuid4())),
    ("nonce", "AAAA"), ("nonce", None), ("issued_at", True), ("expires_at", False),
    ("challenge", "AAAA"), ("challenge", None), ("challenge", "A" * 42 + "B="),
    ("issued_at", 1001), ("issued_at", 940), ("expires_at", 1000), ("expires_at", 1061),
    ("extra", "field"),
])
def test_invalid_fields(challenge, field, value):
    fields = strict_json_loads(challenge.encode())
    fields[field] = value
    with pytest.raises(InvalidChallenge):
        parse(canonical_json_bytes(fields), challenge)


def test_reject_ambiguous_encodings_and_invalid_local_binding(challenge):
    raw = challenge.encode()
    for malformed in (raw + b" ", raw.decode(), b'{"version":1,' + raw[1:], b"{}", b"x" * 4097,
                      raw.replace(b'"version":2', b'"version":2.0'), raw.replace(b'"challenge"', b'"random"')):
        with pytest.raises(InvalidChallenge):
            parse(malformed, challenge)
    with pytest.raises(InvalidChallenge):
        replace(challenge, connection_id="unbound")
    with pytest.raises(InvalidChallenge):
        replace(challenge, issued_at=940, expires_at=1000).signing_input()


def test_member1_signing_vector(monkeypatch):
    monkeypatch.setattr(possession, "time", lambda: 1893456000)
    scope = AccountScope("https://chat.test", "11111111-1111-4111-8111-111111111111")
    device = "22222222-2222-4222-8222-222222222222"
    connection = "33333333-3333-4333-8333-333333333333"
    raw = (
        b'{"account_id":"11111111-1111-4111-8111-111111111111",'
        b'"challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",'
        b'"challenge_id":"44444444-4444-4444-8444-444444444444",'
        b'"connection_id":"33333333-3333-4333-8333-333333333333",'
        b'"device_id":"22222222-2222-4222-8222-222222222222",'
        b'"expires_at":1893456060,"issued_at":1893456000,"purpose":"device_auth",'
        b'"server_id":"srv","version":2}'
    )
    challenge = DeviceChallenge.parse(raw, scope, device, connection, server_id="srv")
    assert challenge.nonce == bytes(range(32))
    assert challenge.signing_input() == b"InfoSec-ChatRoom/v2/device-auth/signature\x00" + raw
