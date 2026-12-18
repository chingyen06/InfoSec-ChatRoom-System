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
                           os.urandom(32), 1000, 1060)


def parse(raw, expected):
    return DeviceChallenge.parse(raw, expected.scope, expected.device_id, expected.connection_id)


def test_canonical_challenge_and_domain(challenge):
    raw = challenge.encode()
    assert parse(raw, challenge) == challenge
    signed = challenge.signing_input()
    assert signed == b"InfoSec-ChatRoom/draft/device-possession/v1\x00" + raw
    assert not signed.startswith((HANDSHAKE_INIT_DOMAIN, HANDSHAKE_RESPONSE_DOMAIN, SIGNATURE_DOMAIN))
    assert challenge.device_id not in repr(challenge)


@pytest.mark.parametrize("field,value", [
    ("version", True), ("version", 2), ("purpose", "login"), ("server_url", "https://chat.test/"),
    ("account_id", str(uuid4())), ("device_id", str(uuid4())), ("connection_id", str(uuid4())),
    ("nonce", "AAAA"), ("nonce", None), ("issued_at", True), ("expires_at", False),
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
                      raw.replace(b'"version":1', b'"version":1.0'), raw.replace(b'"nonce"', b'"random"')):
        with pytest.raises(InvalidChallenge):
            parse(malformed, challenge)
    with pytest.raises(InvalidChallenge):
        replace(challenge, connection_id="unbound")
    with pytest.raises(InvalidChallenge):
        replace(challenge, issued_at=940, expires_at=1000).signing_input()
