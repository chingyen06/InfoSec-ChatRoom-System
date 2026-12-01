import pytest

from client.crypto.key_manager import (
    generate_ed25519_keypair,
    generate_x25519_keypair,
)

from client.crypto.signature import (
    sign_message,
    verify_signature,
)


def test_sign_and_verify():
    private_key, public_key = generate_ed25519_keypair()

    message = b"Hello Secure ChatRoom"

    signature = sign_message(private_key, message)

    assert verify_signature(
        public_key,
        message,
        signature,
    ) is True


def test_signature_length():
    private_key, _ = generate_ed25519_keypair()

    signature = sign_message(
        private_key,
        b"Hello",
    )

    assert isinstance(signature, bytes)
    assert len(signature) == 64


def test_same_message_same_signature():
    private_key, _ = generate_ed25519_keypair()

    message = b"Hello Secure ChatRoom"

    signature_1 = sign_message(private_key, message)
    signature_2 = sign_message(private_key, message)

    assert signature_1 == signature_2


def test_different_messages_different_signatures():
    private_key, _ = generate_ed25519_keypair()

    signature_1 = sign_message(private_key, b"Message A")
    signature_2 = sign_message(private_key, b"Message B")

    assert signature_1 != signature_2


def test_unicode_message():
    private_key, public_key = generate_ed25519_keypair()

    message = "這是一則具有數位簽章的訊息。".encode("utf-8")

    signature = sign_message(private_key, message)

    assert verify_signature(
        public_key,
        message,
        signature,
    ) is True

def test_tampered_message_rejected():
    private_key, public_key = generate_ed25519_keypair()

    original_message = b"Hello Bob"
    tampered_message = b"Hello Eve"

    signature = sign_message(
        private_key,
        original_message,
    )

    assert verify_signature(
        public_key,
        tampered_message,
        signature,
    ) is False

def test_tampered_signature_rejected():
    private_key, public_key = generate_ed25519_keypair()

    message = b"Hello Bob"

    signature = sign_message(private_key, message)

    tampered_signature = bytearray(signature)
    tampered_signature[0] ^= 0x01

    assert verify_signature(
        public_key,
        message,
        bytes(tampered_signature),
    ) is False

def test_wrong_public_key_rejected():
    alice_private, _ = generate_ed25519_keypair()
    _, bob_public = generate_ed25519_keypair()

    message = b"Hello Bob"

    signature = sign_message(
        alice_private,
        message,
    )

    assert verify_signature(
        bob_public,
        message,
        signature,
    ) is False

def test_impersonation_rejected():
    _, alice_public = generate_ed25519_keypair()
    eve_private, _ = generate_ed25519_keypair()

    message = b"Message from Alice"

    forged_signature = sign_message(
        eve_private,
        message,
    )

    assert verify_signature(
        alice_public,
        message,
        forged_signature,
    ) is False

def test_invalid_signature_length():
    _, public_key = generate_ed25519_keypair()

    assert verify_signature(
        public_key,
        b"Hello",
        b"invalid-signature",
    ) is False


def test_invalid_private_key_type():
    private_key, _ = generate_x25519_keypair()

    with pytest.raises(TypeError):
        sign_message(private_key, b"Hello")


def test_invalid_public_key_type():
    _, public_key = generate_x25519_keypair()

    with pytest.raises(TypeError):
        verify_signature(
            public_key,
            b"Hello",
            bytes(64),
        )


def test_invalid_message_type():
    private_key, _ = generate_ed25519_keypair()

    with pytest.raises(TypeError):
        sign_message(private_key, "Hello")