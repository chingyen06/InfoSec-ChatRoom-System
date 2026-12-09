import json
import uuid

from concurrent.futures import ThreadPoolExecutor

import pytest

from cryptography.exceptions import InvalidTag

from client.crypto.key_manager import (
    generate_ed25519_keypair,
)

from client.crypto.encryption import (
    decrypt_message,
)

from client.crypto.signature import (
    verify_signature,
)

from client.protocol import (
    SessionIdentity,
    SessionRole,
    SessionState,
    SecureSession,
    SessionRegistry,

    HandshakeMessage,
    InitiatorHandshake,
    respond_to_handshake,

    establish_session_keys,

    ConfirmationMessage,
    KeyConfirmationController,

    SecureMessageEnvelope,

    encrypt_secure_message,
    build_secure_send_frame,

    build_aad,
    build_envelope_signature_input,

    canonical_envelope_bytes,
    parse_envelope_json,
    parse_receive_frame_json,

    InvalidPlaintextError,
    InvalidSigningKeyError,
    MessageEncryptionError,

    SessionStateError,
    SessionExpiredError,
    SessionLimitError,
)

from client.protocol.constants import (
    MAX_PLAINTEXT_BYTES,
)

from client.protocol import secure_messaging


def establish_test_sessions(
    *,
    max_messages=2**20,
    lifetime_seconds=3600,
):

    alice_private, alice_public = (
        generate_ed25519_keypair()
    )

    bob_private, bob_public = (
        generate_ed25519_keypair()
    )

    alice_identity = SessionIdentity.create_initiator(
        local_user_id=str(uuid.uuid4()),
        local_device_id=str(uuid.uuid4()),

        peer_user_id=str(uuid.uuid4()),
        peer_device_id=str(uuid.uuid4()),
    )

    bob_identity = SessionIdentity(
        session_id=alice_identity.session_id,

        local_user_id=alice_identity.peer_user_id,
        local_device_id=alice_identity.peer_device_id,

        peer_user_id=alice_identity.local_user_id,
        peer_device_id=alice_identity.local_device_id,

        role=SessionRole.RESPONDER,
    )

    alice = SecureSession(
        alice_identity,

        max_messages=max_messages,

        lifetime_seconds=lifetime_seconds,
    )

    bob = SecureSession(
        bob_identity,

        max_messages=max_messages,

        lifetime_seconds=lifetime_seconds,
    )

    alice_registry = SessionRegistry(
        local_user_id=alice_identity.local_user_id,

        local_device_id=alice_identity.local_device_id,
    )

    bob_registry = SessionRegistry(
        local_user_id=bob_identity.local_user_id,

        local_device_id=bob_identity.local_device_id,
    )

    initiator = InitiatorHandshake(
        alice,

        alice_registry,

        alice_private,

        bob_public,
    )

    initiation = initiator.start()

    response, bob_result = respond_to_handshake(
        HandshakeMessage.from_json(
            initiation.to_bytes()
        ),

        bob,

        bob_registry,

        bob_private,

        alice_public,
    )

    alice_result = initiator.finish(
        HandshakeMessage.from_json(
            response.to_bytes()
        )
    )

    alice_keys = establish_session_keys(
        alice,

        alice_result,
    )

    bob_keys = establish_session_keys(
        bob,

        bob_result,
    )

    alice_controller = KeyConfirmationController(
        alice,

        alice_keys,
    )

    bob_controller = KeyConfirmationController(
        bob,

        bob_keys,
    )

    init_proof = alice_controller.start()

    response_proof = bob_controller.respond(
        ConfirmationMessage.from_json(
            init_proof.to_bytes()
        )
    )

    alice_controller.finish(
        ConfirmationMessage.from_json(
            response_proof.to_bytes()
        )
    )

    assert alice.state == SessionState.ACTIVE
    assert bob.state == SessionState.ACTIVE

    return {
        "alice": alice,
        "bob": bob,

        "alice_private": alice_private,
        "alice_public": alice_public,

        "bob_private": bob_private,
        "bob_public": bob_public,
    }


@pytest.fixture
def established():

    return establish_test_sessions()


def encrypt_from_alice(
    context,
    plaintext=b"Hello Bob",
):

    return encrypt_secure_message(
        session=context["alice"],

        signing_private_key=context["alice_private"],

        plaintext=plaintext,
    )


def decrypt_for_test(
    receiver,
    sender_public_key,
    envelope,
):
    """
    Test-only receiver implementation.

    Production decryption will be added
    in Phase 2-3-2.
    """

    key = receiver.prepare_incoming(
        envelope.header
    )

    assert verify_signature(
        sender_public_key,

        build_envelope_signature_input(
            envelope
        ),

        envelope.signature,
    )

    plaintext = decrypt_message(
        key,

        envelope.nonce,

        envelope.ciphertext,

        build_aad(envelope.header),
    )

    receiver.commit_incoming(
        envelope.header
    )

    return plaintext

# ==============================
# Encryption Correctness
# ==============================

def test_returns_secure_envelope(established):

    envelope = encrypt_from_alice(
        established
    )

    assert type(envelope) is SecureMessageEnvelope

    assert len(envelope.nonce) == 12

    assert len(envelope.signature) == 64


@pytest.mark.parametrize(
    "plaintext",
    [
        b"",
        b"Hello Bob",
        "繁體中文安全訊息".encode("utf-8"),
        bytes(range(256)),
        b"x" * MAX_PLAINTEXT_BYTES,
    ],
)
def test_encryption_round_trip(
    established,
    plaintext,
):

    envelope = encrypt_from_alice(
        established,

        plaintext,
    )

    recovered = decrypt_for_test(
        established["bob"],

        established["alice_public"],

        envelope,
    )

    assert recovered == plaintext

    assert len(envelope.ciphertext) == (
        len(plaintext) + 16
    )


def test_valid_ed25519_signature(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    assert verify_signature(
        established["alice_public"],

        build_envelope_signature_input(
            envelope
        ),

        envelope.signature,
    )


def test_authenticated_header_matches_session(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    identity = established["alice"].identity

    header = envelope.header

    assert header.session_id == identity.session_id

    assert header.sender_id == identity.local_user_id

    assert (
        header.sender_device_id
        == identity.local_device_id
    )

    assert header.recipient_id == identity.peer_user_id

    assert (
        header.recipient_device_id
        == identity.peer_device_id
    )

    assert header.sequence == 1

    assert header.version == 2

    assert header.type == "message"


def test_bidirectional_encryption(established):

    alice_message = encrypt_from_alice(
        established,

        b"Hello Bob",
    )

    bob_message = encrypt_secure_message(
        session=established["bob"],

        signing_private_key=established["bob_private"],

        plaintext=b"Hello Alice",
    )

    assert decrypt_for_test(
        established["bob"],

        established["alice_public"],

        alice_message,
    ) == b"Hello Bob"

    assert decrypt_for_test(
        established["alice"],

        established["bob_public"],

        bob_message,
    ) == b"Hello Alice"

    assert alice_message.header.sequence == 1

    assert bob_message.header.sequence == 1


def test_wrong_directional_key_rejected(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    # Alice's receive key is for Bob -> Alice,
    # not Alice -> Bob.

    incoming_header = (
        established["bob"].identity.outgoing_header(1)
    )

    wrong_key = established["alice"].prepare_incoming(
        incoming_header
    )

    with pytest.raises(InvalidTag):

        decrypt_message(
            wrong_key,

            envelope.nonce,

            envelope.ciphertext,

            build_aad(envelope.header),
        )

# ==============================
# Input Validation
# ==============================

@pytest.mark.parametrize(
    "plaintext",
    [
        None,
        "Hello Bob",
        123,
        {},
        bytearray(b"Hello Bob"),
        memoryview(b"Hello Bob"),
    ],
)
def test_invalid_plaintext_rejected(
    established,
    plaintext,
):

    alice = established["alice"]

    with pytest.raises(InvalidPlaintextError):

        encrypt_from_alice(
            established,

            plaintext,
        )

    assert alice.sent_count == 0


def test_oversized_plaintext_rejected(
    established,
):

    alice = established["alice"]

    with pytest.raises(InvalidPlaintextError):

        encrypt_from_alice(
            established,

            b"x" * (MAX_PLAINTEXT_BYTES + 1),
        )

    assert alice.sent_count == 0


@pytest.mark.parametrize(
    "private_key",
    [
        None,
        b"x" * 32,
        "invalid",
        {},
    ],
)
def test_invalid_signing_key_rejected(
    established,
    private_key,
):

    with pytest.raises(InvalidSigningKeyError):

        encrypt_secure_message(
            session=established["alice"],

            signing_private_key=private_key,

            plaintext=b"Hello",
        )

    assert established["alice"].sent_count == 0


def test_public_key_cannot_sign(
    established,
):

    with pytest.raises(InvalidSigningKeyError):

        encrypt_secure_message(
            session=established["alice"],

            signing_private_key=(
                established["alice_public"]
            ),

            plaintext=b"Hello",
        )

    assert established["alice"].sent_count == 0


def test_invalid_session_rejected(
    established,
):

    with pytest.raises(SessionStateError):

        encrypt_secure_message(
            session=None,

            signing_private_key=(
                established["alice_private"]
            ),

            plaintext=b"Hello",
        )


def test_invalid_input_does_not_consume_sequence(
    established,
):

    with pytest.raises(InvalidPlaintextError):

        encrypt_from_alice(
            established,

            "Invalid input",
        )

    envelope = encrypt_from_alice(
        established
    )

    assert envelope.header.sequence == 1

# ==============================
# Session State Tests
# ==============================

@pytest.mark.parametrize(
    "state",
    [
        SessionState.PENDING,
        SessionState.NEGOTIATING,
        SessionState.CONFIRMING,
    ],
)
def test_inactive_session_cannot_encrypt(
    established,
    state,
):

    session = SecureSession(
        established["alice"].identity
    )

    if state in (
        SessionState.NEGOTIATING,

        SessionState.CONFIRMING,
    ):

        session.begin_negotiation()

    if state == SessionState.CONFIRMING:

        session.install_keys(
            send_key=b"a" * 32,

            receive_key=b"b" * 32,
        )

    assert session.state == state

    with pytest.raises(SessionStateError):

        encrypt_secure_message(
            session=session,

            signing_private_key=(
                established["alice_private"]
            ),

            plaintext=b"Hello",
        )

    assert session.sent_count == 0


def test_closed_session_cannot_encrypt(
    established,
):

    established["alice"].close()

    with pytest.raises(SessionStateError):

        encrypt_from_alice(
            established
        )

    assert established["alice"].sent_count == 0


def test_expired_session_cannot_encrypt(
    monkeypatch,
):

    clock = [1000.0]

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",

        lambda: clock[0],
    )

    context = establish_test_sessions(
        lifetime_seconds=60
    )

    clock[0] = 1060.0

    with pytest.raises(SessionExpiredError):

        encrypt_from_alice(context)

    assert context["alice"].state == (
        SessionState.EXPIRED
    )

    assert context["alice"].sent_count == 0

# ==============================
# Sequence Management
# ==============================

def test_outgoing_sequence_increments(
    established,
):

    envelopes = [
        encrypt_from_alice(
            established,

            b"Message",
        )

        for _ in range(3)
    ]

    assert [
        envelope.header.sequence

        for envelope in envelopes
    ] == [1, 2, 3]

    assert established["alice"].sent_count == 3


def test_fresh_nonce_for_each_message(
    established,
):

    envelopes = [
        encrypt_from_alice(
            established,

            b"Identical plaintext",
        )

        for _ in range(10)
    ]

    nonces = {
        envelope.nonce

        for envelope in envelopes
    }

    assert len(nonces) == 10


def test_session_message_limit():

    context = establish_test_sessions(
        max_messages=2
    )

    first = encrypt_from_alice(context)

    second = encrypt_from_alice(context)

    assert first.header.sequence == 1

    assert second.header.sequence == 2

    with pytest.raises(SessionLimitError):

        encrypt_from_alice(context)

    assert context["alice"].sent_count == 2


def test_concurrent_encryption_sequences(
    established,
):

    def encrypt(index):

        return encrypt_from_alice(
            established,

            str(index).encode("utf-8"),
        )

    with ThreadPoolExecutor(
        max_workers=8
    ) as executor:

        envelopes = list(
            executor.map(
                encrypt,

                range(100),
            )
        )

    sequences = [
        envelope.header.sequence

        for envelope in envelopes
    ]

    assert sorted(sequences) == list(
        range(1, 101)
    )

    assert len(set(sequences)) == 100

    assert established["alice"].sent_count == 100

    for envelope in envelopes:

        assert verify_signature(
            established["alice_public"],

            build_envelope_signature_input(
                envelope
            ),

            envelope.signature,
        )


def test_directional_sequences_are_independent(
    established,
):

    first_alice = encrypt_from_alice(
        established
    )

    second_alice = encrypt_from_alice(
        established
    )

    first_bob = encrypt_secure_message(
        session=established["bob"],

        signing_private_key=established["bob_private"],

        plaintext=b"Hello Alice",
    )

    assert first_alice.header.sequence == 1

    assert second_alice.header.sequence == 2

    assert first_bob.header.sequence == 1

# ==============================
# Failure Handling Tests
# ==============================

def test_encryption_failure_consumes_sequence(
    established,
    monkeypatch,
):

    def failing_encryption(*args, **kwargs):

        raise RuntimeError(
            "simulated encryption failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            secure_messaging,

            "encrypt_message",

            failing_encryption,
        )

        with pytest.raises(MessageEncryptionError):

            encrypt_from_alice(
                established
            )

    assert established["alice"].sent_count == 1

    envelope = encrypt_from_alice(
        established
    )

    assert envelope.header.sequence == 2


def test_signing_failure_consumes_sequence(
    established,
    monkeypatch,
):

    def failing_signature(*args, **kwargs):

        raise RuntimeError(
            "simulated signature failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            secure_messaging,

            "sign_message",

            failing_signature,
        )

        with pytest.raises(MessageEncryptionError):

            encrypt_from_alice(
                established
            )

    assert established["alice"].sent_count == 1

    envelope = encrypt_from_alice(
        established
    )

    assert envelope.header.sequence == 2


def test_failed_encryption_respects_message_limit(
    monkeypatch,
):

    context = establish_test_sessions(
        max_messages=1
    )

    def failing_encryption(*args, **kwargs):

        raise RuntimeError(
            "simulated encryption failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            secure_messaging,

            "encrypt_message",

            failing_encryption,
        )

        with pytest.raises(MessageEncryptionError):

            encrypt_from_alice(context)

    with pytest.raises(SessionLimitError):

        encrypt_from_alice(context)

    assert context["alice"].sent_count == 1


def test_session_closed_during_encryption(
    established,
    monkeypatch,
):

    original_encrypt = (
        secure_messaging.encrypt_message
    )

    def encrypt_and_close(*args, **kwargs):

        result = original_encrypt(
            *args,
            **kwargs,
        )

        established["alice"].close()

        return result

    monkeypatch.setattr(
        secure_messaging,

        "encrypt_message",

        encrypt_and_close,
    )

    with pytest.raises(SessionStateError):

        encrypt_from_alice(
            established
        )

    assert established["alice"].state == (
        SessionState.CLOSED
    )

    assert established["alice"].sent_count == 1


def test_session_expired_during_encryption(
    monkeypatch,
):

    clock = [1000.0]

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",

        lambda: clock[0],
    )

    context = establish_test_sessions(
        lifetime_seconds=60
    )

    original_encrypt = (
        secure_messaging.encrypt_message
    )

    def encrypt_and_expire(*args, **kwargs):

        result = original_encrypt(
            *args,
            **kwargs,
        )

        clock[0] = 1060.0

        return result

    monkeypatch.setattr(
        secure_messaging,

        "encrypt_message",

        encrypt_and_expire,
    )

    with pytest.raises(SessionExpiredError):

        encrypt_from_alice(context)

    assert context["alice"].state == (
        SessionState.EXPIRED
    )

    assert context["alice"].sent_count == 1

# ==============================
# Serialization and Frame Tests
# ==============================

def test_envelope_serialization_round_trip(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    encoded = canonical_envelope_bytes(
        envelope
    )

    restored = parse_envelope_json(
        encoded
    )

    assert restored == envelope

    assert decrypt_for_test(
        established["bob"],

        established["alice_public"],

        restored,
    ) == b"Hello Bob"


def test_secure_send_frame_structure(
    established,
):

    frame = build_secure_send_frame(
        session=established["alice"],

        signing_private_key=established["alice_private"],

        plaintext=b"Hello Bob",
    )

    assert set(frame) == {
        "v",
        "type",
        "data",
    }

    assert frame["v"] == 1

    assert frame["type"] == "message"

    assert set(frame["data"]) == {
        "version",
        "session_id",
        "recipient_id",
        "recipient_device_id",
        "sequence",
        "nonce",
        "ciphertext",
        "signature",
    }

    assert frame["data"]["version"] == 2

    assert frame["data"]["sequence"] == 1


def test_send_frame_does_not_contain_secrets(
    established,
):

    frame = build_secure_send_frame(
        session=established["alice"],

        signing_private_key=established["alice_private"],

        plaintext=b"Private message",
    )

    forbidden_fields = {
        "plaintext",
        "private_key",
        "shared_secret",
        "session_key",
        "send_key",
        "receive_key",
        "local_confirmation_key",
        "peer_confirmation_key",
    }

    assert set(frame["data"]).isdisjoint(
        forbidden_fields
    )


def test_server_frame_reconstruction(
    established,
):

    frame = build_secure_send_frame(
        session=established["alice"],

        signing_private_key=established["alice_private"],

        plaintext=b"Hello Bob",
    )

    identity = established["alice"].identity

    # Simulated server response.
    server_frame = {
        "v": frame["v"],

        "type": frame["type"],

        "data": {
            **frame["data"],

            "type": "message",

            "sender_id": identity.local_user_id,

            "sender_device_id": identity.local_device_id,

            "id": str(uuid.uuid4()),

            "created_at": "2026-01-01T00:00:00Z",
        },
    }

    envelope = parse_receive_frame_json(
        json.dumps(server_frame)
    )

    assert decrypt_for_test(
        established["bob"],

        established["alice_public"],

        envelope,
    ) == b"Hello Bob"


def test_frame_creation_consumes_one_sequence(
    established,
):

    frame = build_secure_send_frame(
        session=established["alice"],

        signing_private_key=established["alice_private"],

        plaintext=b"Hello Bob",
    )

    assert frame["data"]["sequence"] == 1

    assert established["alice"].sent_count == 1

    envelope = encrypt_from_alice(
        established
    )

    assert envelope.header.sequence == 2

