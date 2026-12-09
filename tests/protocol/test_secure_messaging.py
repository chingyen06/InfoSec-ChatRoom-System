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

from dataclasses import replace

from client.crypto.signature import (
    sign_message,
)

from client.protocol import (
    decrypt_secure_message,
    decrypt_secure_receive_frame,

    build_signature_input,

    MessageDecryptionError,
    MessageAuthenticationError,
    InvalidVerificationKeyError,

    SessionIdentityError,
    ReplayRejectedError,

    InvalidFieldError,
    UnsupportedVersionError,
    DuplicateJSONKeyError,
    ProtocolError,
)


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
    Compatibility helper for existing
    encryption integration tests.
    """

    return decrypt_secure_message(
        session=receiver,

        trusted_signing_public_key=(
            sender_public_key
        ),

        envelope=envelope,
    )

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

# ==============================
# Decryption Test Helpers
# ==============================

def decrypt_for_bob(
    context,
    envelope,
):

    return decrypt_secure_message(
        session=context["bob"],

        trusted_signing_public_key=(
            context["alice_public"]
        ),

        envelope=envelope,
    )


def flip_first_byte(value: bytes) -> bytes:

    return (
        bytes([value[0] ^ 1])
        + value[1:]
    )


def make_server_receive_frame(
    envelope,
):

    return {
        "v": 1,

        "type": "message",

        "data": {
            **envelope.to_dict(),

            "id": str(uuid.uuid4()),

            "created_at": (
                "2026-01-01T00:00:00Z"
            ),
        },
    }

# ==============================
# Decryption Correctness
# ==============================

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
def test_decryption_round_trip(
    established,
    plaintext,
):

    envelope = encrypt_from_alice(
        established,
        plaintext,
    )

    recovered = decrypt_for_bob(
        established,
        envelope,
    )

    assert type(recovered) is bytes

    assert recovered == plaintext

    assert (
        established["bob"]
        .highest_received_sequence == 1
    )


def test_production_encryption_independent_decryption(
    established,
):

    envelope = encrypt_from_alice(
        established,
        b"Independent verification",
    )

    receiver = established["bob"]

    key = receiver.prepare_incoming(
        envelope.header
    )

    assert verify_signature(
        established["alice_public"],

        build_envelope_signature_input(
            envelope
        ),

        envelope.signature,
    )

    recovered = decrypt_message(
        key,

        envelope.nonce,

        envelope.ciphertext,

        build_aad(envelope.header),
    )

    receiver.commit_incoming(
        envelope.header
    )

    assert recovered == (
        b"Independent verification"
    )


def test_decryption_updates_replay_state(
    established,
):

    bob = established["bob"]

    envelope = encrypt_from_alice(
        established
    )

    assert bob.highest_received_sequence == 0

    decrypt_for_bob(
        established,
        envelope,
    )

    assert bob.highest_received_sequence == 1


def test_receive_does_not_consume_send_sequence(
    established,
):

    bob = established["bob"]

    envelope = encrypt_from_alice(
        established
    )

    decrypt_for_bob(
        established,
        envelope,
    )

    assert bob.sent_count == 0

    response = encrypt_secure_message(
        session=bob,

        signing_private_key=(
            established["bob_private"]
        ),

        plaintext=b"Hello Alice",
    )

    assert response.header.sequence == 1


def test_production_bidirectional_decryption(
    established,
):

    alice_envelope = encrypt_from_alice(
        established,
        b"Hello Bob",
    )

    bob_envelope = encrypt_secure_message(
        session=established["bob"],

        signing_private_key=(
            established["bob_private"]
        ),

        plaintext=b"Hello Alice",
    )

    assert decrypt_for_bob(
        established,
        alice_envelope,
    ) == b"Hello Bob"

    assert decrypt_secure_message(
        session=established["alice"],

        trusted_signing_public_key=(
            established["bob_public"]
        ),

        envelope=bob_envelope,

    ) == b"Hello Alice"

    assert (
        established["alice"]
        .highest_received_sequence == 1
    )

    assert (
        established["bob"]
        .highest_received_sequence == 1
    )

# ==============================
# Decryption Input Validation
# ==============================

@pytest.mark.parametrize(
    "envelope",
    [
        None,
        {},
        b"invalid",
        "invalid",
    ],
)
def test_invalid_secure_envelope_rejected(
    established,
    envelope,
):

    with pytest.raises(InvalidFieldError):

        decrypt_for_bob(
            established,
            envelope,
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )


@pytest.mark.parametrize(
    "public_key",
    [
        None,
        b"x" * 32,
        "invalid",
        {},
    ],
)
def test_invalid_verification_key_rejected(
    established,
    public_key,
):

    envelope = encrypt_from_alice(
        established
    )

    with pytest.raises(
        InvalidVerificationKeyError
    ):

        decrypt_secure_message(
            session=established["bob"],

            trusted_signing_public_key=public_key,

            envelope=envelope,
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )


def test_private_key_rejected_as_verification_key(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    with pytest.raises(
        InvalidVerificationKeyError
    ):

        decrypt_secure_message(
            session=established["bob"],

            trusted_signing_public_key=(
                established["alice_private"]
            ),

            envelope=envelope,
        )


def test_invalid_decryption_session_rejected(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    with pytest.raises(SessionStateError):

        decrypt_secure_message(
            session=None,

            trusted_signing_public_key=(
                established["alice_public"]
            ),

            envelope=envelope,
        )

# ==============================
# Decryption Session State
# ==============================

@pytest.mark.parametrize(
    "state",
    [
        SessionState.PENDING,
        SessionState.NEGOTIATING,
        SessionState.CONFIRMING,
    ],
)
def test_inactive_session_cannot_decrypt(
    established,
    state,
):

    envelope = encrypt_from_alice(
        established
    )

    receiver = SecureSession(
        established["bob"].identity
    )

    if state in (
        SessionState.NEGOTIATING,
        SessionState.CONFIRMING,
    ):

        receiver.begin_negotiation()

    if state == SessionState.CONFIRMING:

        receiver.install_keys(
            send_key=b"a" * 32,

            receive_key=b"b" * 32,
        )

    assert receiver.state == state

    with pytest.raises(SessionStateError):

        decrypt_secure_message(
            session=receiver,

            trusted_signing_public_key=(
                established["alice_public"]
            ),

            envelope=envelope,
        )

    assert (
        receiver.highest_received_sequence == 0
    )


def test_closed_session_cannot_decrypt(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    established["bob"].close()

    with pytest.raises(SessionStateError):

        decrypt_for_bob(
            established,
            envelope,
        )


def test_expired_session_cannot_decrypt(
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

    envelope = encrypt_from_alice(context)

    clock[0] = 1060.0

    with pytest.raises(SessionExpiredError):

        decrypt_for_bob(
            context,
            envelope,
        )

    assert context["bob"].state == (
        SessionState.EXPIRED
    )

    assert (
        context["bob"]
        .highest_received_sequence == 0
    )

# ==============================
# Header Identity Tampering
# ==============================

@pytest.mark.parametrize(
    "field",
    [
        "session_id",
        "sender_id",
        "sender_device_id",
        "recipient_id",
        "recipient_device_id",
    ],
)
def test_decryption_rejects_identity_tampering(
    established,
    field,
):

    envelope = encrypt_from_alice(
        established
    )

    modified_header = replace(
        envelope.header,

        **{field: str(uuid.uuid4())},
    )

    modified = replace(
        envelope,

        header=modified_header,
    )

    with pytest.raises(SessionIdentityError):

        decrypt_for_bob(
            established,
            modified,
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )

# ==============================
# Payload and Signature Tampering
# ==============================

@pytest.mark.parametrize(
    "field",
    [
        "nonce",
        "ciphertext",
        "signature",
    ],
)
def test_decryption_rejects_payload_tampering(
    established,
    field,
):

    envelope = encrypt_from_alice(
        established
    )

    modified = replace(
        envelope,

        **{
            field: flip_first_byte(
                getattr(envelope, field)
            )
        },
    )

    with pytest.raises(
        MessageAuthenticationError
    ):

        decrypt_for_bob(
            established,
            modified,
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )

    # The original valid message remains acceptable.

    assert decrypt_for_bob(
        established,
        envelope,
    ) == b"Hello Bob"


def test_wrong_trusted_signing_key_rejected(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    _, wrong_public_key = (
        generate_ed25519_keypair()
    )

    with pytest.raises(
        MessageAuthenticationError
    ):

        decrypt_secure_message(
            session=established["bob"],

            trusted_signing_public_key=(
                wrong_public_key
            ),

            envelope=envelope,
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )


def test_sequence_tampering_does_not_update_replay(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    modified = replace(
        envelope,

        header=replace(
            envelope.header,

            sequence=10000,
        ),
    )

    with pytest.raises(
        MessageAuthenticationError
    ):

        decrypt_for_bob(
            established,
            modified,
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )

    assert decrypt_for_bob(
        established,
        envelope,
    ) == b"Hello Bob"

    assert (
        established["bob"]
        .highest_received_sequence == 1
    )

def test_valid_signature_invalid_gcm_tag_rejected(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    # Modify the final byte of the GCM tag.

    modified_ciphertext = (
        envelope.ciphertext[:-1]

        + bytes([
            envelope.ciphertext[-1] ^ 1
        ])
    )

    # Re-sign the modified ciphertext using
    # the legitimate signing key.

    signature = sign_message(
        established["alice_private"],

        build_signature_input(
            envelope.header,

            envelope.nonce,

            modified_ciphertext,
        ),
    )

    modified = replace(
        envelope,

        ciphertext=modified_ciphertext,

        signature=signature,
    )

    # Signature verification must succeed.

    assert verify_signature(
        established["alice_public"],

        build_envelope_signature_input(
            modified
        ),

        modified.signature,
    )

    # GCM authentication must still fail.

    with pytest.raises(
        MessageAuthenticationError
    ):

        decrypt_for_bob(
            established,
            modified,
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )

    # Failed authentication must not consume
    # the original message sequence.

    assert decrypt_for_bob(
        established,
        envelope,
    ) == b"Hello Bob"

def test_invalid_signature_prevents_aes_decryption(
    established,
    monkeypatch,
):

    envelope = encrypt_from_alice(
        established
    )

    modified = replace(
        envelope,

        signature=flip_first_byte(
            envelope.signature
        ),
    )

    calls = []

    def unexpected_decryption(*args, **kwargs):

        calls.append(True)

        pytest.fail(
            "AES decryption must not run "
            "before valid signature verification"
        )

    monkeypatch.setattr(
        secure_messaging,

        "decrypt_message",

        unexpected_decryption,
    )

    with pytest.raises(
        MessageAuthenticationError
    ):

        decrypt_for_bob(
            established,
            modified,
        )

    assert calls == []

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )

# ==============================
# Basic Replay Integration
# ==============================

def test_duplicate_envelope_rejected(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    decrypt_for_bob(
        established,
        envelope,
    )

    with pytest.raises(ReplayRejectedError):

        decrypt_for_bob(
            established,
            envelope,
        )

    assert (
        established["bob"]
        .highest_received_sequence == 1
    )


def test_out_of_order_decryption(
    established,
):

    messages = [
        encrypt_from_alice(
            established,

            str(index).encode(),
        )

        for index in (1, 2, 3)
    ]

    for index in (2, 0, 1):

        recovered = decrypt_for_bob(
            established,
            messages[index],
        )

        assert recovered == (
            str(index + 1).encode()
        )

    assert (
        established["bob"]
        .highest_received_sequence == 3
    )


def test_replay_rejected_before_signature_verification(
    established,
    monkeypatch,
):

    envelope = encrypt_from_alice(
        established
    )

    decrypt_for_bob(
        established,
        envelope,
    )

    def unexpected_verification(*args, **kwargs):

        pytest.fail(
            "known replay must be rejected "
            "before signature verification"
        )

    monkeypatch.setattr(
        secure_messaging,

        "verify_signature",

        unexpected_verification,
    )

    with pytest.raises(ReplayRejectedError):

        decrypt_for_bob(
            established,
            envelope,
        )

# ==============================
# Decryption Failure Handling
# ==============================

def test_decryption_failure_preserves_replay_state(
    established,
    monkeypatch,
):

    envelope = encrypt_from_alice(
        established
    )

    def failing_decryption(*args, **kwargs):

        raise RuntimeError(
            "simulated decryption failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            secure_messaging,

            "decrypt_message",

            failing_decryption,
        )

        with pytest.raises(MessageDecryptionError):

            decrypt_for_bob(
                established,
                envelope,
            )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )

    assert decrypt_for_bob(
        established,
        envelope,
    ) == b"Hello Bob"


def test_signature_verification_failure_preserves_replay(
    established,
    monkeypatch,
):

    envelope = encrypt_from_alice(
        established
    )

    def failing_verification(*args, **kwargs):

        raise RuntimeError(
            "simulated verification failure"
        )

    with monkeypatch.context() as patch:

        patch.setattr(
            secure_messaging,

            "verify_signature",

            failing_verification,
        )

        with pytest.raises(MessageDecryptionError):

            decrypt_for_bob(
                established,
                envelope,
            )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )

    assert decrypt_for_bob(
        established,
        envelope,
    ) == b"Hello Bob"

def test_session_closed_during_decryption(
    established,
    monkeypatch,
):

    envelope = encrypt_from_alice(
        established
    )

    original_decrypt = (
        secure_messaging.decrypt_message
    )

    def decrypt_and_close(*args, **kwargs):

        result = original_decrypt(
            *args,
            **kwargs,
        )

        established["bob"].close()

        return result

    monkeypatch.setattr(
        secure_messaging,

        "decrypt_message",

        decrypt_and_close,
    )

    with pytest.raises(SessionStateError):

        decrypt_for_bob(
            established,
            envelope,
        )

    assert established["bob"].state == (
        SessionState.CLOSED
    )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )


def test_session_expired_during_decryption(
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

    envelope = encrypt_from_alice(context)

    original_decrypt = (
        secure_messaging.decrypt_message
    )

    def decrypt_and_expire(*args, **kwargs):

        result = original_decrypt(
            *args,
            **kwargs,
        )

        clock[0] = 1060.0

        return result

    monkeypatch.setattr(
        secure_messaging,

        "decrypt_message",

        decrypt_and_expire,
    )

    with pytest.raises(SessionExpiredError):

        decrypt_for_bob(
            context,
            envelope,
        )

    assert context["bob"].state == (
        SessionState.EXPIRED
    )

    assert (
        context["bob"]
        .highest_received_sequence == 0
    )

# ==============================
# Secure Receive Frame Tests
# ==============================

@pytest.mark.parametrize(
    "as_bytes",
    [False, True],
)
def test_secure_receive_frame_round_trip(
    established,
    as_bytes,
):

    envelope = encrypt_from_alice(
        established
    )

    frame = make_server_receive_frame(
        envelope
    )

    raw_frame = json.dumps(frame)

    if as_bytes:

        raw_frame = raw_frame.encode(
            "utf-8"
        )

    recovered = decrypt_secure_receive_frame(
        session=established["bob"],

        trusted_signing_public_key=(
            established["alice_public"]
        ),

        raw_frame=raw_frame,
    )

    assert recovered == b"Hello Bob"


def test_receive_frame_duplicate_sequence_field(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    frame = make_server_receive_frame(
        envelope
    )

    raw_frame = json.dumps(frame)

    raw_frame = raw_frame.replace(
        '"sequence": 1',

        '"sequence": 1, "sequence": 999',

        1,
    )

    with pytest.raises(DuplicateJSONKeyError):

        decrypt_secure_receive_frame(
            session=established["bob"],

            trusted_signing_public_key=(
                established["alice_public"]
            ),

            raw_frame=raw_frame,
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )


@pytest.mark.parametrize(
    "version",
    [0, 1, 3, True, "2"],
)
def test_receive_frame_downgrade_rejected(
    established,
    version,
):

    envelope = encrypt_from_alice(
        established
    )

    frame = make_server_receive_frame(
        envelope
    )

    frame["data"]["version"] = version

    with pytest.raises(UnsupportedVersionError):

        decrypt_secure_receive_frame(
            session=established["bob"],

            trusted_signing_public_key=(
                established["alice_public"]
            ),

            raw_frame=json.dumps(frame),
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )


def test_receive_frame_legacy_plaintext_rejected(
    established,
):

    frame = {
        "v": 1,

        "type": "message",

        "data": {
            "version": 1,

            "ciphertext": "Unencrypted message",

            "nonce": None,
        },
    }

    with pytest.raises(ProtocolError):

        decrypt_secure_receive_frame(
            session=established["bob"],

            trusted_signing_public_key=(
                established["alice_public"]
            ),

            raw_frame=json.dumps(frame),
        )

def test_receive_frame_server_metadata_not_authenticated(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    frame = make_server_receive_frame(
        envelope
    )

    frame["data"]["id"] = str(
        uuid.uuid4()
    )

    frame["data"]["created_at"] = (
        "2026-02-01T00:00:00Z"
    )

    assert decrypt_secure_receive_frame(
        session=established["bob"],

        trusted_signing_public_key=(
            established["alice_public"]
        ),

        raw_frame=json.dumps(frame),

    ) == b"Hello Bob"


def test_receive_frame_modified_sender_rejected(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    frame = make_server_receive_frame(
        envelope
    )

    frame["data"]["sender_id"] = str(
        uuid.uuid4()
    )

    with pytest.raises(SessionIdentityError):

        decrypt_secure_receive_frame(
            session=established["bob"],

            trusted_signing_public_key=(
                established["alice_public"]
            ),

            raw_frame=json.dumps(frame),
        )

    assert (
        established["bob"]
        .highest_received_sequence == 0
    )


def test_receive_frame_replay_rejected(
    established,
):

    envelope = encrypt_from_alice(
        established
    )

    first_frame = make_server_receive_frame(
        envelope
    )

    second_frame = make_server_receive_frame(
        envelope
    )

    # The server-generated message IDs differ,
    # but the authenticated message is the same.

    assert (
        first_frame["data"]["id"]
        != second_frame["data"]["id"]
    )

    decrypt_secure_receive_frame(
        session=established["bob"],

        trusted_signing_public_key=(
            established["alice_public"]
        ),

        raw_frame=json.dumps(first_frame),
    )

    with pytest.raises(ReplayRejectedError):

        decrypt_secure_receive_frame(
            session=established["bob"],

            trusted_signing_public_key=(
                established["alice_public"]
            ),

            raw_frame=json.dumps(second_frame),
        )

