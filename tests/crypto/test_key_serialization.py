import pytest

from client.crypto.key_manager import (
    generate_x25519_keypair,
    generate_ed25519_keypair,
    serialize_public_key,
    serialize_private_key,
    deserialize_x25519_public_key,
    deserialize_x25519_private_key,
    deserialize_ed25519_public_key,
    deserialize_ed25519_private_key,
)


def test_x25519_public_key_round_trip():
    _, public_key = generate_x25519_keypair()

    raw = serialize_public_key(public_key)

    restored = deserialize_x25519_public_key(raw)

    assert serialize_public_key(restored) == raw


def test_x25519_private_key_round_trip():
    private_key, public_key = generate_x25519_keypair()

    raw = serialize_private_key(private_key)

    restored = deserialize_x25519_private_key(raw)

    assert serialize_private_key(restored) == raw

    assert serialize_public_key(
        restored.public_key()
    ) == serialize_public_key(public_key)


def test_ed25519_public_key_round_trip():
    _, public_key = generate_ed25519_keypair()

    raw = serialize_public_key(public_key)

    restored = deserialize_ed25519_public_key(raw)

    assert serialize_public_key(restored) == raw


def test_ed25519_private_key_round_trip():
    private_key, public_key = generate_ed25519_keypair()

    raw = serialize_private_key(private_key)

    restored = deserialize_ed25519_private_key(raw)

    assert serialize_private_key(restored) == raw

    assert serialize_public_key(
        restored.public_key()
    ) == serialize_public_key(public_key)


@pytest.mark.parametrize(
    "deserialize",
    [
        deserialize_x25519_public_key,
        deserialize_x25519_private_key,
        deserialize_ed25519_public_key,
        deserialize_ed25519_private_key,
    ],
)
def test_invalid_key_length(deserialize):
    with pytest.raises(ValueError):
        deserialize(b"invalid-key")


@pytest.mark.parametrize(
    "deserialize",
    [
        deserialize_x25519_public_key,
        deserialize_x25519_private_key,
        deserialize_ed25519_public_key,
        deserialize_ed25519_private_key,
    ],
)
def test_invalid_key_type(deserialize):
    with pytest.raises(TypeError):
        deserialize("invalid-key")
