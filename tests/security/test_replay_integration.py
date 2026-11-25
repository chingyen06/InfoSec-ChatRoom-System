
import os
import json

import pytest

from cryptography.exceptions import InvalidTag

from client.crypto.key_manager import (
    generate_ed25519_keypair,
)

from client.crypto.encryption import (
    encrypt_message,
    decrypt_message,
)

from client.crypto.signature import (
    sign_message,
    verify_signature,
)

from client.security.replay_protection import (
    ReplayProtection,
    SequenceGenerator,
)


def build_test_aad(sequence_number: int) -> bytes:
    """
    僅供 Phase 1-6 測試使用。
    """
    metadata = {
        "version": 1,
        "session_id": "test-session",
        "sender_device_id": "alice-A1",
        "recipient_device_id": "bob-B1",
        "sequence_number": sequence_number,
    }

    return json.dumps(
        metadata,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")


def build_test_signing_data(
    aad: bytes,
    nonce: bytes,
    ciphertext: bytes,
) -> bytes:
    return (
        b"InfoSec-ChatRoom/v1/test-replay\x00"
        + len(aad).to_bytes(4, "big")
        + aad
        + len(nonce).to_bytes(4, "big")
        + nonce
        + len(ciphertext).to_bytes(4, "big")
        + ciphertext
    )


def create_test_message(
    session_key,
    signing_key,
    sequence_number,
    plaintext,
):
    aad = build_test_aad(sequence_number)

    nonce, ciphertext = encrypt_message(
        session_key,
        plaintext,
        aad,
    )

    signature = sign_message(
        signing_key,
        build_test_signing_data(
            aad,
            nonce,
            ciphertext,
        ),
    )

    return {
        "sequence_number": sequence_number,
        "nonce": nonce,
        "ciphertext": ciphertext,
        "signature": signature,
    }


def receive_test_message(
    session_key,
    trusted_public_key,
    protection,
    payload,
):
    sequence = payload["sequence_number"]

    # 1. Replay 預檢查，不修改狀態
    if not protection.can_accept(sequence):
        raise ValueError("Replay detected")

    # 2. 重建受驗證的 AAD
    aad = build_test_aad(sequence)

    # 3. 驗證數位簽章
    signing_data = build_test_signing_data(
        aad,
        payload["nonce"],
        payload["ciphertext"],
    )

    if not verify_signature(
        trusted_public_key,
        signing_data,
        payload["signature"],
    ):
        raise ValueError("Invalid signature")

    # 4. 解密並驗證 GCM Authentication Tag
    plaintext = decrypt_message(
        session_key,
        payload["nonce"],
        payload["ciphertext"],
        aad,
    )

    # 5. 所有驗證成功後才更新狀態
    if not protection.accept(sequence):
        raise ValueError("Replay detected")

    return plaintext


def test_encrypted_message_replay_rejected():
    session_key = os.urandom(32)
    private_key, public_key = generate_ed25519_keypair()

    generator = SequenceGenerator()
    protection = ReplayProtection()

    payload = create_test_message(
        session_key,
        private_key,
        generator.next_sequence(),
        b"Hello Bob",
    )

    # 第一次接收
    plaintext = receive_test_message(
        session_key,
        public_key,
        protection,
        payload,
    )

    assert plaintext == b"Hello Bob"

    # 攻擊者重新傳送完全相同的封包
    with pytest.raises(
        ValueError,
        match="Replay detected",
    ):
        receive_test_message(
            session_key,
            public_key,
            protection,
            payload,
        )


def test_modified_sequence_rejected():
    session_key = os.urandom(32)
    private_key, public_key = generate_ed25519_keypair()

    protection = ReplayProtection()

    payload = create_test_message(
        session_key,
        private_key,
        1,
        b"Hello Bob",
    )

    tampered = dict(payload)
    tampered["sequence_number"] = 2

    with pytest.raises(
        ValueError,
        match="Invalid signature",
    ):
        receive_test_message(
            session_key,
            public_key,
            protection,
            tampered,
        )

    assert protection.highest_sequence == 0


def test_forged_high_sequence_does_not_advance_window():
    session_key = os.urandom(32)

    alice_private, alice_public = generate_ed25519_keypair()
    eve_private, _ = generate_ed25519_keypair()

    protection = ReplayProtection()

    forged_payload = create_test_message(
        session_key,
        eve_private,
        1000000,
        b"Forged Message",
    )

    with pytest.raises(
        ValueError,
        match="Invalid signature",
    ):
        receive_test_message(
            session_key,
            alice_public,
            protection,
            forged_payload,
        )

    # 驗證失敗，接收視窗不應移動
    assert protection.highest_sequence == 0

    valid_payload = create_test_message(
        session_key,
        alice_private,
        1,
        b"Valid Message",
    )

    assert receive_test_message(
        session_key,
        alice_public,
        protection,
        valid_payload,
    ) == b"Valid Message"


def test_invalid_gcm_tag_does_not_advance_window():
    session_key = os.urandom(32)
    wrong_key = os.urandom(32)

    private_key, public_key = generate_ed25519_keypair()

    protection = ReplayProtection()

    payload = create_test_message(
        wrong_key,
        private_key,
        1000,
        b"Invalid encrypted message",
    )

    with pytest.raises(InvalidTag):
        receive_test_message(
            session_key,
            public_key,
            protection,
            payload,
        )

    assert protection.highest_sequence == 0
    assert protection.can_accept(1) is True


def test_out_of_order_encrypted_messages():
    session_key = os.urandom(32)
    private_key, public_key = generate_ed25519_keypair()

    protection = ReplayProtection(window_size=8)

    messages = {
        sequence: create_test_message(
            session_key,
            private_key,
            sequence,
            f"Message {sequence}".encode(),
        )
        for sequence in [1, 2, 3]
    }

    for sequence in [1, 3, 2]:
        plaintext = receive_test_message(
            session_key,
            public_key,
            protection,
            messages[sequence],
        )

        assert plaintext == f"Message {sequence}".encode()

    assert protection.highest_sequence == 3

    with pytest.raises(
        ValueError,
        match="Replay detected",
    ):
        receive_test_message(
            session_key,
            public_key,
            protection,
            messages[2],
        )
