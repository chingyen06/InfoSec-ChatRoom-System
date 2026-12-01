from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519


SIGNATURE_LENGTH = 64


def sign_message(
    private_key: ed25519.Ed25519PrivateKey,
    message: bytes,
) -> bytes:
    """
    使用 Ed25519 Private Key 產生數位簽章。

    Args:
        private_key: Ed25519 Private Key
        message: 需要簽署的資料

    Returns:
        64 Bytes Digital Signature
    """
    if not isinstance(private_key, ed25519.Ed25519PrivateKey):
        raise TypeError("private_key must be an Ed25519 private key")

    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")

    signature = private_key.sign(message)

    return signature


def verify_signature(
    public_key: ed25519.Ed25519PublicKey,
    message: bytes,
    signature: bytes,
) -> bool:
    """
    使用 Ed25519 Public Key 驗證數位簽章。

    Args:
        public_key: Ed25519 Public Key
        message: 原始簽署資料
        signature: Digital Signature

    Returns:
        True: 驗證成功
        False: 驗證失敗
    """
    if not isinstance(public_key, ed25519.Ed25519PublicKey):
        raise TypeError("public_key must be an Ed25519 public key")

    if not isinstance(message, bytes):
        raise TypeError("message must be bytes")

    if not isinstance(signature, bytes):
        raise TypeError("signature must be bytes")

    if len(signature) != SIGNATURE_LENGTH:
        return False

    try:
        public_key.verify(signature, message)
        return True

    except InvalidSignature:
        return False
