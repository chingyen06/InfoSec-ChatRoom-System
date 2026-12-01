
from client.crypto.key_manager import (
    generate_x25519_keypair,
    generate_ed25519_keypair,
    serialize_public_key,
    serialize_private_key,
)


def test_generate_x25519_keypair():
    private_key, public_key = generate_x25519_keypair()

    assert private_key is not None
    assert public_key is not None

    assert len(serialize_private_key(private_key)) == 32
    assert len(serialize_public_key(public_key)) == 32


def test_generate_ed25519_keypair():
    private_key, public_key = generate_ed25519_keypair()

    assert private_key is not None
    assert public_key is not None

    assert len(serialize_private_key(private_key)) == 32
    assert len(serialize_public_key(public_key)) == 32


def test_x25519_keypairs_are_different():
    private_key_1, public_key_1 = generate_x25519_keypair()
    private_key_2, public_key_2 = generate_x25519_keypair()

    assert serialize_private_key(private_key_1) != serialize_private_key(private_key_2)
    assert serialize_public_key(public_key_1) != serialize_public_key(public_key_2)


def test_ed25519_keypairs_are_different():
    private_key_1, public_key_1 = generate_ed25519_keypair()
    private_key_2, public_key_2 = generate_ed25519_keypair()

    assert serialize_private_key(private_key_1) != serialize_private_key(private_key_2)
    assert serialize_public_key(public_key_1) != serialize_public_key(public_key_2)


def test_x25519_shared_secret():
    alice_private, alice_public = generate_x25519_keypair()
    bob_private, bob_public = generate_x25519_keypair()

    alice_secret = alice_private.exchange(bob_public)
    bob_secret = bob_private.exchange(alice_public)

    assert alice_secret == bob_secret
    assert len(alice_secret) == 32


def test_ed25519_sign_and_verify():
    private_key, public_key = generate_ed25519_keypair()

    message = b"Hello Secure ChatRoom"
    signature = private_key.sign(message)

    # 驗證成功時不會拋出例外
    public_key.verify(signature, message)
