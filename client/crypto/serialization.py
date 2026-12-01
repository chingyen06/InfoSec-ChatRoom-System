import base64
import binascii


def encode_base64(data: bytes) -> str:
    """
    將 Bytes 轉換成 Base64 String。
    """
    if not isinstance(data, bytes):
        raise TypeError("data must be bytes")

    return base64.b64encode(data).decode("ascii")


def decode_base64(encoded_data: str) -> bytes:
    """
    將 Base64 String 還原成 Bytes。
    """
    if not isinstance(encoded_data, str):
        raise TypeError("encoded_data must be str")

    try:
        decoded = base64.b64decode(
            encoded_data,
            validate=True,
        )

    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid Base64 data") from exc

    # 拒絕非標準或不一致的 Base64 表示
    if encode_base64(decoded) != encoded_data:
        raise ValueError("Non-canonical Base64 data")

    return decoded
