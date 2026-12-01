from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


SESSION_KEY_LENGTH = 32
SESSION_KEY_INFO = b"InfoSec-ChatRoom/v1/session-key"


def derive_session_key(
    shared_secret: bytes,
    salt: bytes,
    info: bytes = SESSION_KEY_INFO,
) -> bytes:
    """
    使用 HKDF-SHA256 從共享秘密衍生 256-bit Session Key。

    Args:
        shared_secret: X25519 計算出的 Shared Secret
        salt: 雙方協議使用的 Salt
        info: 金鑰用途與協定版本識別

    Returns:
        32 Bytes Session Key
    """
    if not isinstance(shared_secret, bytes) or len(shared_secret) != 32:
        raise ValueError("shared_secret must be 32 bytes")

    if not isinstance(salt, bytes) or len(salt) != 32:
        raise ValueError("salt must be 32 bytes")

    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=SESSION_KEY_LENGTH,
        salt=salt,
        info=info,
    )

    return hkdf.derive(shared_secret)
