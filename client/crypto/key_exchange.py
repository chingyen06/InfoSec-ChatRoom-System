from cryptography.hazmat.primitives.asymmetric import x25519


def exchange_shared_secret(
    private_key: x25519.X25519PrivateKey,
    peer_public_key: x25519.X25519PublicKey,
) -> bytes:
    """
    使用 X25519 計算共享秘密。

    Args:
        private_key: 自己的 X25519 Private Key
        peer_public_key: 對方的 X25519 Public Key

    Returns:
        32 Bytes Shared Secret
    """
    if not isinstance(private_key, x25519.X25519PrivateKey):
        raise TypeError("private_key must be an X25519 private key")

    if not isinstance(peer_public_key, x25519.X25519PublicKey):
        raise TypeError("peer_public_key must be an X25519 public key")

    shared_secret = private_key.exchange(peer_public_key)

    # X25519 的低階金鑰情況由 cryptography 函式庫處理。
    # 共享秘密不能直接作為訊息加密金鑰。
    return shared_secret