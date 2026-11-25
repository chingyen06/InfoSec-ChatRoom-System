import pytest

from client.crypto.key_manager import (
    generate_x25519_keypair,
    generate_ed25519_keypair,
)
from client.crypto.key_exchange import exchange_shared_secret


def test_shared_secret_matches():
    alice_private, alice_public = generate_x25519_keypair()
    bob_private, bob_public = generate_x25519_keypair()

    alice_secret = exchange_shared_secret(
        alice_private,
        bob_public,
    )

    bob_secret = exchange_shared_secret(
        bob_private,
        alice_public,
    )

    assert alice_secret == bob_secret
    assert len(alice_secret) == 32


def test_different_peers_produce_different_secrets():
    alice_private, _ = generate_x25519_keypair()
    _, bob_public = generate_x25519_keypair()
    _, charlie_public = generate_x25519_keypair()

    bob_secret = exchange_shared_secret(
        alice_private,
        bob_public,
    )

    charlie_secret = exchange_shared_secret(
        alice_private,
        charlie_public,
    )

    assert bob_secret != charlie_secret


def test_rejects_wrong_key_type():
    ed_private, ed_public = generate_ed25519_keypair()

    with pytest.raises(TypeError):
        exchange_shared_secret(ed_private, ed_public)
