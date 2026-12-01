import hashlib
import hmac

from cryptography.hazmat.primitives.asymmetric import (
    x25519,
    ed25519,
)

from client.crypto.key_manager import serialize_public_key


def generate_fingerprint(
    public_key: (
        x25519.X25519PublicKey
        | ed25519.Ed25519PublicKey
    ),
) -> str:
    """
    使用 SHA-256 產生 Public Key Fingerprint。
    """
    if isinstance(public_key, x25519.X25519PublicKey):
        algorithm = b"X25519"

    elif isinstance(public_key, ed25519.Ed25519PublicKey):
        algorithm = b"Ed25519"

    else:
        raise TypeError("Unsupported public key type")

    key_bytes = serialize_public_key(public_key)

    fingerprint_data = (
        b"InfoSec-ChatRoom/v1/public-key-fingerprint\x00"
        + algorithm
        + b"\x00"
        + key_bytes
    )

    return hashlib.sha256(fingerprint_data).hexdigest()


def verify_fingerprint(
    public_key: (
        x25519.X25519PublicKey
        | ed25519.Ed25519PublicKey
    ),
    expected_fingerprint: str,
) -> bool:
    """
    比對 Public Key 與預期的可信任 Fingerprint。
    """
    if not isinstance(expected_fingerprint, str):
        raise TypeError("expected_fingerprint must be str")

    if len(expected_fingerprint) != 64:
        return False

    if any(
        char not in "0123456789abcdefABCDEF"
        for char in expected_fingerprint
    ):
        return False

    actual_fingerprint = generate_fingerprint(public_key)

    return hmac.compare_digest(
        actual_fingerprint,
        expected_fingerprint.lower(),
    )
