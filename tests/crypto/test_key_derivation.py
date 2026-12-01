import os
import pytest

from client.crypto.key_derivation import derive_session_key


def test_derive_session_key():
    shared_secret = os.urandom(32)
    salt = os.urandom(32)

    session_key = derive_session_key(shared_secret, salt)

    assert isinstance(session_key, bytes)
    assert len(session_key) == 32


def test_same_inputs_produce_same_key():
    shared_secret = os.urandom(32)
    salt = os.urandom(32)

    key_1 = derive_session_key(shared_secret, salt)
    key_2 = derive_session_key(shared_secret, salt)

    assert key_1 == key_2


def test_different_salts_produce_different_keys():
    shared_secret = os.urandom(32)

    key_1 = derive_session_key(shared_secret, os.urandom(32))
    key_2 = derive_session_key(shared_secret, os.urandom(32))

    assert key_1 != key_2


def test_different_info_produces_different_keys():
    shared_secret = os.urandom(32)
    salt = os.urandom(32)

    key_1 = derive_session_key(
        shared_secret, salt, b"chatroom/encryption"
    )
    key_2 = derive_session_key(
        shared_secret, salt, b"chatroom/backup"
    )

    assert key_1 != key_2


def test_rejects_invalid_shared_secret():
    with pytest.raises(ValueError):
        derive_session_key(b"too-short", os.urandom(32))


def test_rejects_invalid_salt():
    with pytest.raises(ValueError):
        derive_session_key(os.urandom(32), b"short")
