import os

from client.crypto.key_manager import (
    generate_x25519_keypair,
    generate_ed25519_keypair,
)

from client.crypto.key_exchange import exchange_shared_secret
from client.crypto.key_derivation import derive_session_key

from client.crypto.encryption import (
    encrypt_message,
    decrypt_message,
)

from client.crypto.signature import (
    sign_message,
    verify_signature,
)


def build_test_signing_data(
    aad: bytes,
    nonce: bytes,
    ciphertext: bytes,
) -> bytes:
    """
    僅供 Phase 1-4 整合測試使用。
    正式格式將於 Phase 2 定義。
    """
    return (
        b"InfoSec-ChatRoom/v1/test-message\x00"
        + len(aad).to_bytes(4, "big")
        + aad
        + len(nonce).to_bytes(4, "big")
        + nonce
        + len(ciphertext).to_bytes(4, "big")
        + ciphertext
    )


def test_signed_encrypted_message():
    # Phase 1-1: Key Generation
    alice_x_private, alice_x_public = generate_x25519_keypair()
    bob_x_private, bob_x_public = generate_x25519_keypair()

    alice_ed_private, alice_ed_public = generate_ed25519_keypair()

    # Phase 1-2: Key Exchange
    alice_secret = exchange_shared_secret(
        alice_x_private,
        bob_x_public,
    )

    bob_secret = exchange_shared_secret(
        bob_x_private,
        alice_x_public,
    )

    salt = os.urandom(32)

    alice_key = derive_session_key(alice_secret, salt)
    bob_key = derive_session_key(bob_secret, salt)

    assert alice_key == bob_key

    # Phase 1-3: Encryption
    plaintext = b"Hello Bob, this is Alice."
    aad = b"sender=alice;recipient=bob;message_id=001"

    nonce, ciphertext = encrypt_message(
        alice_key,
        plaintext,
        aad,
    )

    # Phase 1-4: Digital Signature
    signing_data = build_test_signing_data(
        aad,
        nonce,
        ciphertext,
    )

    signature = sign_message(
        alice_ed_private,
        signing_data,
    )

    # Bob: Signature Verification
    received_data = build_test_signing_data(
        aad,
        nonce,
        ciphertext,
    )

    assert verify_signature(
        alice_ed_public,
        received_data,
        signature,
    ) is True

    # Bob: Decryption
    decrypted = decrypt_message(
        bob_key,
        nonce,
        ciphertext,
        aad,
    )

    assert decrypted == plaintext


import pytest


@pytest.mark.parametrize(
    "field",
    ["aad", "nonce", "ciphertext"],
)
def test_signed_payload_tampering_rejected(field):
    private_key, public_key = generate_ed25519_keypair()

    session_key = os.urandom(32)
    aad = b"sender=alice;recipient=bob"

    nonce, ciphertext = encrypt_message(
        session_key,
        b"Secret Message",
        aad,
    )

    signing_data = build_test_signing_data(
        aad,
        nonce,
        ciphertext,
    )

    signature = sign_message(
        private_key,
        signing_data,
    )

    payload = {
        "aad": aad,
        "nonce": nonce,
        "ciphertext": ciphertext,
    }

    # 修改指定欄位的第一個 Bit
    tampered = bytearray(payload[field])
    tampered[0] ^= 0x01
    payload[field] = bytes(tampered)

    tampered_data = build_test_signing_data(
        payload["aad"],
        payload["nonce"],
        payload["ciphertext"],
    )

    assert verify_signature(
        public_key,
        tampered_data,
        signature,
    ) is False

