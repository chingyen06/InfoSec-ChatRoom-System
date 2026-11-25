import os
import pytest

from cryptography.exceptions import InvalidTag

from client.crypto.key_manager import generate_x25519_keypair
from client.crypto.key_exchange import exchange_shared_secret
from client.crypto.key_derivation import derive_session_key
from client.crypto.encryption import (
    encrypt_message,
    decrypt_message,
)


def test_alice_sends_encrypted_message_to_bob():
    # Phase 1-1: Key Generation
    alice_private, alice_public = generate_x25519_keypair()
    bob_private, bob_public = generate_x25519_keypair()

    # Phase 1-2: Key Exchange
    alice_secret = exchange_shared_secret(
        alice_private,
        bob_public,
    )

    bob_secret = exchange_shared_secret(
        bob_private,
        alice_public,
    )

    salt = os.urandom(32)

    alice_key = derive_session_key(alice_secret, salt)
    bob_key = derive_session_key(bob_secret, salt)

    assert alice_key == bob_key

    # Phase 1-3: Encryption
    plaintext = "Hello Bob, this is Alice.".encode("utf-8")
    aad = b"sender=alice;recipient=bob;message_id=001"

    nonce, ciphertext = encrypt_message(
        alice_key,
        plaintext,
        aad,
    )

    # Bob decrypts the message
    decrypted = decrypt_message(
        bob_key,
        nonce,
        ciphertext,
        aad,
    )

    assert decrypted == plaintext


def test_third_party_cannot_decrypt():
    alice_private, _ = generate_x25519_keypair()
    _, bob_public = generate_x25519_keypair()
    eve_private, _ = generate_x25519_keypair()

    salt = os.urandom(32)

    alice_secret = exchange_shared_secret(
        alice_private,
        bob_public,
    )

    eve_secret = exchange_shared_secret(
        eve_private,
        bob_public,
    )

    alice_key = derive_session_key(alice_secret, salt)
    eve_key = derive_session_key(eve_secret, salt)

    assert alice_key != eve_key

    nonce, ciphertext = encrypt_message(
        alice_key,
        b"Secret Message for Bob",
    )

    with pytest.raises(InvalidTag):
        decrypt_message(
            eve_key,
            nonce,
            ciphertext,
        )
