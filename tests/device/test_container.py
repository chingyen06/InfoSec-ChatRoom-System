import json
import os
from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.identity import DeviceIdentity
from client.crypto import encryption
from client.crypto.key_manager import serialize_private_key
from client.device._container import CorruptKeys, LockedKeys, _header, _open, _seal
from client.device._record import _generate
from client.domain.context import AccountScope


@pytest.fixture
def record():
    return _generate(AccountScope("https://chat.test", uuid4()), "筆電")


def test_header_binds_public_metadata(record):
    material = record.material
    salt = os.urandom(16)
    identity = DeviceIdentity(material.scope, uuid4(), *record.references)
    header = json.loads(_header(material, identity, salt))
    assert header["version"] == 1
    assert header["material"]["scope"]["account_id"] == material.scope.account_id
    assert header["material"]["x25519_key_ref"] == record.references[0]
    assert header["device_id"] == identity.device_id
    assert header["state"] == "bound"
    assert json.loads(_header(material, None, salt))["state"] == "provisioned"
    with pytest.raises(CorruptKeys):
        _header(material, None, salt, revoked=True)


def test_round_trip_and_authentication(record):
    secret = os.urandom(32)
    scope = record.material.scope
    blob = _seal(record, secret)
    assert secret not in blob
    for private in (record.x_key, record.e_key):
        assert serialize_private_key(private) not in blob
    assert _open(blob, scope, secret).material == record.material
    with pytest.raises(LockedKeys):
        _open(blob, scope, os.urandom(32))
    for offset in (-1, -17, -92, blob.index(record.references[0].encode())):
        damaged = bytearray(blob)
        if offset < 0:
            damaged[offset] ^= 1
        else:
            damaged[offset] = 65 if damaged[offset] != 65 else 66
        with pytest.raises(LockedKeys):
            _open(bytes(damaged), scope, secret)


def test_invalid_header_rejected_before_derivation(record, monkeypatch):
    secret = os.urandom(32)
    scope = record.material.scope
    blob = _seal(record, secret)
    monkeypatch.setattr("client.device._container._derive", lambda *_: pytest.fail("unexpected KDF"))
    for old, new in ((b"131072", b"999999999"), (b'"version":1', b'"version":2'),
                     (b"signing", b"agreement"), (b"X25519", b"Ed25519")):
        assert old in blob
        with pytest.raises(CorruptKeys):
            _open(blob.replace(old, new, 1), scope, secret)
    with pytest.raises(CorruptKeys):
        _open(blob, replace(scope, account_id=uuid4()), secret)


def test_authenticated_private_key_substitution(record, monkeypatch):
    original = encryption.encrypt_message

    def substitute(key, plaintext, aad):
        return original(key, plaintext[32:] + plaintext[:32], aad)

    monkeypatch.setattr(encryption, "encrypt_message", substitute)
    secret = os.urandom(32)
    blob = _seal(record, secret)
    with pytest.raises(CorruptKeys):
        _open(blob, record.material.scope, secret)
