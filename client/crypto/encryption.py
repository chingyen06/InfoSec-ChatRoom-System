import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEY_LENGTH = 32
NONCE_LENGTH = 12
TAG_LENGTH = 16


def encrypt_message(
    session_key: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> tuple[bytes, bytes]:
    """
    使用 AES-256-GCM 加密訊息。

    Args:
        session_key: 32 Bytes Session Key
        plaintext: 原始訊息
        aad: 額外驗證資料

    Returns:
        nonce, ciphertext_with_tag
    """
    if not isinstance(session_key, bytes) or len(session_key) != KEY_LENGTH:
        raise ValueError("session_key must be 32 bytes")

    if not isinstance(plaintext, bytes):
        raise TypeError("plaintext must be bytes")

    if not isinstance(aad, bytes):
        raise TypeError("aad must be bytes")

    nonce = os.urandom(NONCE_LENGTH)

    aesgcm = AESGCM(session_key)

    ciphertext = aesgcm.encrypt(
        nonce,
        plaintext,
        aad,
    )

    return nonce, ciphertext


def decrypt_message(
    session_key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes = b"",
) -> bytes:
    """
    使用 AES-256-GCM 解密訊息並驗證完整性。

    Args:
        session_key: 32 Bytes Session Key
        nonce: 12 Bytes Nonce
        ciphertext: 密文與 Authentication Tag
        aad: 額外驗證資料

    Returns:
        原始訊息

    Raises:
        InvalidTag: 完整性驗證失敗
    """
    if not isinstance(session_key, bytes) or len(session_key) != KEY_LENGTH:
        raise ValueError("session_key must be 32 bytes")

    if not isinstance(nonce, bytes) or len(nonce) != NONCE_LENGTH:
        raise ValueError("nonce must be 12 bytes")

    if not isinstance(ciphertext, bytes):
        raise TypeError("ciphertext must be bytes")

    if len(ciphertext) < TAG_LENGTH:
        raise ValueError("ciphertext is too short")

    if not isinstance(aad, bytes):
        raise TypeError("aad must be bytes")

    aesgcm = AESGCM(session_key)

    plaintext = aesgcm.decrypt(
        nonce,
        ciphertext,
        aad,
    )

    return plaintext
