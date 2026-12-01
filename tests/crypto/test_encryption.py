import os
import pytest

from cryptography.exceptions import InvalidTag

from client.crypto.encryption import (
    encrypt_message,
    decrypt_message,
)


def test_encrypt_and_decrypt():
    session_key = os.urandom(32)
    plaintext = b"Hello Secure ChatRoom"

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
    )

    decrypted = decrypt_message(
        session_key,
        nonce,
        ciphertext,
    )

    assert decrypted == plaintext


def test_ciphertext_format():
    session_key = os.urandom(32)
    plaintext = b"Hello"

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
    )

    assert len(nonce) == 12
    assert len(ciphertext) == len(plaintext) + 16


def test_same_message_different_nonce():
    session_key = os.urandom(32)
    plaintext = b"Hello Secure ChatRoom"

    nonce_1, ciphertext_1 = encrypt_message(
        session_key,
        plaintext,
    )

    nonce_2, ciphertext_2 = encrypt_message(
        session_key,
        plaintext,
    )

    assert nonce_1 != nonce_2
    assert ciphertext_1 != ciphertext_2


def test_encrypt_and_decrypt_with_aad():
    session_key = os.urandom(32)
    plaintext = b"Hello Bob"
    aad = b"sender=alice;recipient=bob"

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
        aad,
    )

    decrypted = decrypt_message(
        session_key,
        nonce,
        ciphertext,
        aad,
    )

    assert decrypted == plaintext


def test_unicode_message():
    session_key = os.urandom(32)
    plaintext = "你好，這是一則加密訊息。"

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext.encode("utf-8"),
    )

    decrypted = decrypt_message(
        session_key,
        nonce,
        ciphertext,
    )

    assert decrypted.decode("utf-8") == plaintext

def test_wrong_key_rejected():
    session_key = os.urandom(32)
    wrong_key = os.urandom(32)

    plaintext = b"Secret Message"

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
    )

    with pytest.raises(InvalidTag):
        decrypt_message(
            wrong_key,
            nonce,
            ciphertext,
        )

def test_tampered_ciphertext_rejected():
    session_key = os.urandom(32)
    plaintext = b"Secret Message"

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
    )

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01

    with pytest.raises(InvalidTag):
        decrypt_message(
            session_key,
            nonce,
            bytes(tampered),
        )

def test_tampered_tag_rejected():
    session_key = os.urandom(32)
    plaintext = b"Secret Message"

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
    )

    tampered = bytearray(ciphertext)
    tampered[-1] ^= 0x01

    with pytest.raises(InvalidTag):
        decrypt_message(
            session_key,
            nonce,
            bytes(tampered),
        )

def test_tampered_nonce_rejected():
    session_key = os.urandom(32)
    plaintext = b"Secret Message"

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
    )

    tampered_nonce = bytearray(nonce)
    tampered_nonce[0] ^= 0x01

    with pytest.raises(InvalidTag):
        decrypt_message(
            session_key,
            bytes(tampered_nonce),
            ciphertext,
        )

def test_tampered_aad_rejected():
    session_key = os.urandom(32)
    plaintext = b"Secret Message"

    original_aad = b"sender=alice;recipient=bob"
    tampered_aad = b"sender=charlie;recipient=bob"

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
        original_aad,
    )

    with pytest.raises(InvalidTag):
        decrypt_message(
            session_key,
            nonce,
            ciphertext,
            tampered_aad,
        )

def test_invalid_key_length():
    with pytest.raises(ValueError):
        encrypt_message(
            b"invalid-key",
            b"Hello",
        )


def test_invalid_nonce_length():
    session_key = os.urandom(32)

    _, ciphertext = encrypt_message(
        session_key,
        b"Hello",
    )

    with pytest.raises(ValueError):
        decrypt_message(
            session_key,
            b"short",
            ciphertext,
        )


def test_truncated_ciphertext_rejected():
    session_key = os.urandom(32)

    nonce, ciphertext = encrypt_message(
        session_key,
        b"Hello",
    )

    with pytest.raises(ValueError):
        decrypt_message(
            session_key,
            nonce,
            ciphertext[:10],
        )
