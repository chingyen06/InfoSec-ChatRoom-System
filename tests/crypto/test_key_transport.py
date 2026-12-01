
import json

from client.crypto.key_manager import (
    generate_x25519_keypair,
    generate_ed25519_keypair,
    serialize_public_key,
    deserialize_x25519_public_key,
    deserialize_ed25519_public_key,
)

from client.crypto.serialization import (
    encode_base64,
    decode_base64,
)

from client.crypto.fingerprint import (
    generate_fingerprint,
    verify_fingerprint,
)

from client.crypto.key_exchange import (
    exchange_shared_secret,
)

from client.crypto.signature import (
    sign_message,
    verify_signature,
)


def test_x25519_public_key_transport():
    alice_private, alice_public = generate_x25519_keypair()
    bob_private, bob_public = generate_x25519_keypair()

    # 模擬 Alice 已透過可信任管道取得 Bob 的指紋
    trusted_fingerprint = generate_fingerprint(bob_public)

    # Bob: Serialize and Encode
    encoded_key = encode_base64(
        serialize_public_key(bob_public)
    )

    # 模擬 JSON 傳輸
    payload = json.dumps({
        "algorithm": "X25519",
        "public_key": encoded_key,
    })

    # Alice: Decode and Deserialize
    received = json.loads(payload)

    assert received["algorithm"] == "X25519"

    restored_public = deserialize_x25519_public_key(
        decode_base64(received["public_key"])
    )

    # 驗證 Bob Public Key
    assert verify_fingerprint(
        restored_public,
        trusted_fingerprint,
    ) is True

    alice_secret = exchange_shared_secret(
        alice_private,
        restored_public,
    )

    bob_secret = exchange_shared_secret(
        bob_private,
        alice_public,
    )

    assert alice_secret == bob_secret


def test_ed25519_public_key_transport():
    alice_private, alice_public = generate_ed25519_keypair()

    trusted_fingerprint = generate_fingerprint(
        alice_public
    )

    message = b"Hello Bob"

    signature = sign_message(
        alice_private,
        message,
    )

    # 模擬 JSON 傳輸
    payload = json.dumps({
        "algorithm": "Ed25519",
        "public_key": encode_base64(
            serialize_public_key(alice_public)
        ),
        "signature": encode_base64(signature),
    })

    received = json.loads(payload)

    assert received["algorithm"] == "Ed25519"

    restored_public = deserialize_ed25519_public_key(
        decode_base64(received["public_key"])
    )

    restored_signature = decode_base64(
        received["signature"]
    )

    assert verify_fingerprint(
        restored_public,
        trusted_fingerprint,
    ) is True

    assert verify_signature(
        restored_public,
        message,
        restored_signature,
    ) is True


def test_replaced_public_key_rejected():
    _, bob_public = generate_x25519_keypair()
    _, eve_public = generate_x25519_keypair()

    trusted_fingerprint = generate_fingerprint(bob_public)

    # 模擬 Server 將 Bob Public Key 替換成 Eve Public Key
    payload = json.dumps({
        "algorithm": "X25519",
        "public_key": encode_base64(
            serialize_public_key(eve_public)
        ),
    })

    received = json.loads(payload)

    restored_public = deserialize_x25519_public_key(
        decode_base64(received["public_key"])
    )

    assert verify_fingerprint(
        restored_public,
        trusted_fingerprint,
    ) is False
