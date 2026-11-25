import pytest

from client.crypto.key_manager import (
    generate_x25519_keypair,
    generate_ed25519_keypair,
    serialize_public_key,
    deserialize_x25519_public_key,
    deserialize_ed25519_public_key,
)

from client.crypto.fingerprint import (
    generate_fingerprint,
    verify_fingerprint,
)


def test_fingerprint_length():
    _, public_key = generate_ed25519_keypair()

    fingerprint = generate_fingerprint(public_key)

    assert isinstance(fingerprint, str)
    assert len(fingerprint) == 64

    assert all(
        char in "0123456789abcdef"
        for char in fingerprint
    )


def test_same_key_same_fingerprint():
    _, public_key = generate_ed25519_keypair()

    fingerprint_1 = generate_fingerprint(public_key)
    fingerprint_2 = generate_fingerprint(public_key)

    assert fingerprint_1 == fingerprint_2


def test_different_keys_different_fingerprints():
    _, public_key_1 = generate_ed25519_keypair()
    _, public_key_2 = generate_ed25519_keypair()

    assert generate_fingerprint(
        public_key_1
    ) != generate_fingerprint(public_key_2)


def test_fingerprint_after_deserialization():
    _, public_key = generate_ed25519_keypair()

    raw = serialize_public_key(public_key)

    restored = deserialize_ed25519_public_key(raw)

    assert generate_fingerprint(
        restored
    ) == generate_fingerprint(public_key)


def test_algorithm_domain_separation():
    _, public_key = generate_ed25519_keypair()

    raw = serialize_public_key(public_key)

    x_public = deserialize_x25519_public_key(raw)
    ed_public = deserialize_ed25519_public_key(raw)

    assert generate_fingerprint(
        x_public
    ) != generate_fingerprint(ed_public)


def test_verify_correct_fingerprint():
    _, public_key = generate_ed25519_keypair()

    fingerprint = generate_fingerprint(public_key)

    assert verify_fingerprint(
        public_key,
        fingerprint,
    ) is True


def test_verify_uppercase_fingerprint():
    _, public_key = generate_ed25519_keypair()

    fingerprint = generate_fingerprint(public_key)

    assert verify_fingerprint(
        public_key,
        fingerprint.upper(),
    ) is True


def test_wrong_fingerprint_rejected():
    _, alice_public = generate_ed25519_keypair()
    _, eve_public = generate_ed25519_keypair()

    trusted_fingerprint = generate_fingerprint(
        alice_public
    )

    assert verify_fingerprint(
        eve_public,
        trusted_fingerprint,
    ) is False


@pytest.mark.parametrize(
    "invalid_fingerprint",
    ["short", "g" * 64, ""],
)
def test_invalid_fingerprint_rejected(
    invalid_fingerprint,
):
    _, public_key = generate_ed25519_keypair()

    assert verify_fingerprint(
        public_key,
        invalid_fingerprint,
    ) is False


def test_private_key_rejected():
    private_key, _ = generate_x25519_keypair()

    with pytest.raises(TypeError):
        generate_fingerprint(private_key)
