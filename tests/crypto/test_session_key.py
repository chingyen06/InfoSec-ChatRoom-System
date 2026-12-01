import os

from client.crypto.key_manager import generate_x25519_keypair
from client.crypto.key_exchange import exchange_shared_secret
from client.crypto.key_derivation import derive_session_key


def test_alice_bob_derive_same_session_key():
    # 1. 雙方產生 X25519 Key Pair
    alice_private, alice_public = generate_x25519_keypair()
    bob_private, bob_public = generate_x25519_keypair()

    # 2. 雙方使用相同的 Salt
    salt = os.urandom(32)

    # 3. 計算 Shared Secret
    alice_secret = exchange_shared_secret(
        alice_private,
        bob_public,
    )

    bob_secret = exchange_shared_secret(
        bob_private,
        alice_public,
    )

    # 4. 使用 HKDF 衍生 Session Key
    alice_session_key = derive_session_key(
        alice_secret,
        salt,
    )

    bob_session_key = derive_session_key(
        bob_secret,
        salt,
    )

    # 5. 驗證雙方金鑰相同
    assert alice_session_key == bob_session_key
    assert len(alice_session_key) == 32
