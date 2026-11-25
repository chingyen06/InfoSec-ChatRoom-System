
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
from cryptography.hazmat.primitives import serialization


# X25519：產生金鑰交換用 Key Pair
def generate_x25519_keypair():
    private_key = x25519.X25519PrivateKey.generate()
    public_key = private_key.public_key()

    return private_key, public_key


# Ed25519：產生數位簽章用 Key Pair
def generate_ed25519_keypair():
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    return private_key, public_key


# 將 Public Key 序列化成 bytes
def serialize_public_key(public_key):
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


# 將 Private Key 序列化成 bytes
# 僅供後續安全儲存機制使用，不代表可以明文持久化
def serialize_private_key(private_key):
    return private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    )


# X25519 Public Key Deserialization
def deserialize_x25519_public_key(
    key_bytes: bytes,
) -> x25519.X25519PublicKey:

    if not isinstance(key_bytes, bytes):
        raise TypeError("key_bytes must be bytes")

    if len(key_bytes) != 32:
        raise ValueError("X25519 public key must be 32 bytes")

    return x25519.X25519PublicKey.from_public_bytes(
        key_bytes
    )


# X25519 Private Key Deserialization
def deserialize_x25519_private_key(
    key_bytes: bytes,
) -> x25519.X25519PrivateKey:

    if not isinstance(key_bytes, bytes):
        raise TypeError("key_bytes must be bytes")

    if len(key_bytes) != 32:
        raise ValueError("X25519 private key must be 32 bytes")

    return x25519.X25519PrivateKey.from_private_bytes(
        key_bytes
    )


# Ed25519 Public Key Deserialization
def deserialize_ed25519_public_key(
    key_bytes: bytes,
) -> ed25519.Ed25519PublicKey:

    if not isinstance(key_bytes, bytes):
        raise TypeError("key_bytes must be bytes")

    if len(key_bytes) != 32:
        raise ValueError("Ed25519 public key must be 32 bytes")

    return ed25519.Ed25519PublicKey.from_public_bytes(
        key_bytes
    )


# Ed25519 Private Key Deserialization
def deserialize_ed25519_private_key(
    key_bytes: bytes,
) -> ed25519.Ed25519PrivateKey:

    if not isinstance(key_bytes, bytes):
        raise TypeError("key_bytes must be bytes")

    if len(key_bytes) != 32:
        raise ValueError("Ed25519 private key must be 32 bytes")

    return ed25519.Ed25519PrivateKey.from_private_bytes(
        key_bytes
    )
