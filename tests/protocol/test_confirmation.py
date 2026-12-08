import hashlib
import hmac
import uuid

from dataclasses import replace

import pytest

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

from client.protocol import (
    SessionIdentity,
    SessionRole,
    SessionState,
    SecureSession,
    SessionRegistry,

    HandshakeMessage,
    HandshakeResult,
    InitiatorHandshake,
    respond_to_handshake,

    establish_session_keys,

    ConfirmationMessage,
    KeyConfirmationController,

    build_confirmation_input,
    generate_confirmation_proof,
    verify_confirmation_proof,

    SecureMessageEnvelope,
    build_aad,
    build_signature_input,
    build_envelope_signature_input,

    ConfirmationValidationError,
    ConfirmationAuthenticationError,
    ConfirmationIdentityError,
    ConfirmationStateError,

    DuplicateJSONKeyError,
    SessionStateError,
    SessionKeyError,
    ReplayRejectedError,
)


SHARED_SECRET = bytes(range(32))

TRANSCRIPT_HASH = hashlib.sha256(
    b"Key confirmation test"
).digest()

TEST_CONFIRMATION_KEY = b"k" * 32


@pytest.fixture
def identities():

    alice = SessionIdentity.create_initiator(
        local_user_id=str(uuid.uuid4()),

        local_device_id=str(uuid.uuid4()),

        peer_user_id=str(uuid.uuid4()),

        peer_device_id=str(uuid.uuid4()),
    )

    bob = SessionIdentity(
        session_id=alice.session_id,

        local_user_id=alice.peer_user_id,

        local_device_id=alice.peer_device_id,

        peer_user_id=alice.local_user_id,

        peer_device_id=alice.local_device_id,

        role=SessionRole.RESPONDER,
    )

    return alice, bob


@pytest.fixture
def confirming_sessions(identities):

    alice_identity, bob_identity = identities

    sessions = (
        SecureSession(alice_identity),

        SecureSession(bob_identity),
    )

    keys = []

    for session in sessions:

        session.begin_negotiation()

        result = HandshakeResult(
            identity=session.identity,

            shared_secret=SHARED_SECRET,

            transcript_hash=TRANSCRIPT_HASH,
        )

        keys.append(
            establish_session_keys(
                session,
                result,
            )
        )

    return (
        sessions[0],
        sessions[1],
        keys[0],
        keys[1],
    )


@pytest.fixture
def controllers(confirming_sessions):

    alice, bob, alice_keys, bob_keys = (
        confirming_sessions
    )

    return (
        KeyConfirmationController(
            alice,
            alice_keys,
        ),

        KeyConfirmationController(
            bob,
            bob_keys,
        ),
    )


@pytest.fixture
def initiation(controllers):

    alice, _ = controllers

    return alice.start()


def flip_first_byte(value: bytes) -> bytes:

    return (
        bytes([value[0] ^ 1])

        + value[1:]
    )

# ==============================
# Confirmation Message Tests
# ==============================

def test_valid_confirmation_message(
    initiation,
):

    assert initiation.version == 2

    assert initiation.type == "confirmation"

    assert initiation.role == (
        SessionRole.INITIATOR
    )

    assert len(initiation.proof) == 32

    assert len(initiation.transcript_hash) == 32


def test_confirmation_round_trip(
    initiation,
):

    restored = ConfirmationMessage.from_json(
        initiation.to_bytes()
    )

    assert restored == initiation


@pytest.mark.parametrize(
    "version",
    [0, 1, 3, True, 2.0, "2", None],
)
def test_invalid_version_rejected(
    initiation,
    version,
):

    with pytest.raises(
        ConfirmationValidationError
    ):

        replace(
            initiation,
            version=version,
        )


@pytest.mark.parametrize(
    "message_type",
    ["message", "init", "", None],
)
def test_invalid_type_rejected(
    initiation,
    message_type,
):

    with pytest.raises(
        ConfirmationValidationError
    ):

        replace(
            initiation,
            type=message_type,
        )


@pytest.mark.parametrize(
    "role",
    ["initiator", "unknown", None],
)
def test_invalid_internal_role(
    initiation,
    role,
):

    with pytest.raises(
        ConfirmationValidationError
    ):

        replace(
            initiation,
            role=role,
        )


def test_invalid_wire_role(initiation):

    data = initiation.to_dict()

    data["role"] = "unknown"

    with pytest.raises(
        ConfirmationValidationError
    ):

        ConfirmationMessage.from_dict(
            data
        )


@pytest.mark.parametrize(
    "session_id",
    ["invalid", str(uuid.UUID(int=0)), None],
)
def test_invalid_session_id(
    initiation,
    session_id,
):

    with pytest.raises(
        ConfirmationValidationError
    ):

        replace(
            initiation,
            session_id=session_id,
        )


@pytest.mark.parametrize(
    "field",
    ["proof", "transcript_hash"],
)
def test_invalid_binary_field(
    initiation,
    field,
):

    with pytest.raises(
        ConfirmationValidationError
    ):

        replace(
            initiation,

            **{field: b"x" * 31},
        )


def test_invalid_base64(initiation):

    data = initiation.to_dict()

    data["proof"] = "invalid!"

    with pytest.raises(
        ConfirmationValidationError
    ):

        ConfirmationMessage.from_dict(
            data
        )


def test_missing_field(initiation):

    data = initiation.to_dict()

    del data["proof"]

    with pytest.raises(
        ConfirmationValidationError
    ):

        ConfirmationMessage.from_dict(
            data
        )


def test_unknown_field(initiation):

    data = initiation.to_dict()

    data["unknown"] = True

    with pytest.raises(
        ConfirmationValidationError
    ):

        ConfirmationMessage.from_dict(
            data
        )


def test_duplicate_json_field(initiation):

    raw = initiation.to_bytes()

    raw = raw[:-1] + b',"version":2}'

    with pytest.raises(
        DuplicateJSONKeyError
    ):

        ConfirmationMessage.from_json(
            raw
        )

# ==============================
# HMAC Proof Tests
# ==============================

@pytest.mark.parametrize(
    "role, domain",
    [
        (
            SessionRole.INITIATOR,

            b"InfoSec-ChatRoom/v2/"
            b"confirmation/initiator\x00",
        ),

        (
            SessionRole.RESPONDER,

            b"InfoSec-ChatRoom/v2/"
            b"confirmation/responder\x00",
        ),
    ],
)
def test_reference_confirmation_proof(
    role,
    domain,
):

    expected = hmac.new(
        TEST_CONFIRMATION_KEY,

        domain + TRANSCRIPT_HASH,

        hashlib.sha256,
    ).digest()

    actual = generate_confirmation_proof(
        TEST_CONFIRMATION_KEY,

        role,

        TRANSCRIPT_HASH,
    )

    assert actual == expected


def test_valid_confirmation_proof():

    proof = generate_confirmation_proof(
        TEST_CONFIRMATION_KEY,

        SessionRole.INITIATOR,

        TRANSCRIPT_HASH,
    )

    assert verify_confirmation_proof(
        TEST_CONFIRMATION_KEY,

        SessionRole.INITIATOR,

        TRANSCRIPT_HASH,

        proof,
    )


def test_confirmation_domain_separation():

    initiator_proof = (
        generate_confirmation_proof(
            TEST_CONFIRMATION_KEY,

            SessionRole.INITIATOR,

            TRANSCRIPT_HASH,
        )
    )

    responder_proof = (
        generate_confirmation_proof(
            TEST_CONFIRMATION_KEY,

            SessionRole.RESPONDER,

            TRANSCRIPT_HASH,
        )
    )

    assert initiator_proof != responder_proof


@pytest.mark.parametrize(
    "field",
    ["key", "role", "transcript", "proof"],
)
def test_modified_confirmation_input(
    field,
):

    key = TEST_CONFIRMATION_KEY

    role = SessionRole.INITIATOR

    transcript = TRANSCRIPT_HASH

    proof = generate_confirmation_proof(
        key,
        role,
        transcript,
    )

    if field == "key":

        key = flip_first_byte(key)

    elif field == "role":

        role = SessionRole.RESPONDER

    elif field == "transcript":

        transcript = flip_first_byte(
            transcript
        )

    elif field == "proof":

        proof = flip_first_byte(proof)

    assert not verify_confirmation_proof(
        key,

        role,

        transcript,

        proof,
    )


@pytest.mark.parametrize(
    "key",
    [b"", b"x" * 31, b"x" * 33, "invalid"],
)
def test_invalid_confirmation_key(key):

    with pytest.raises(
        ConfirmationValidationError
    ):

        generate_confirmation_proof(
            key,

            SessionRole.INITIATOR,

            TRANSCRIPT_HASH,
        )


def test_invalid_proof_length():

    with pytest.raises(
        ConfirmationValidationError
    ):

        verify_confirmation_proof(
            TEST_CONFIRMATION_KEY,

            SessionRole.INITIATOR,

            TRANSCRIPT_HASH,

            b"x" * 31,
        )


def test_invalid_confirmation_transcript():

    with pytest.raises(
        ConfirmationValidationError
    ):

        build_confirmation_input(
            SessionRole.INITIATOR,

            b"x" * 31,
        )

# ==============================
# Controller State Tests
# ==============================

def test_successful_mutual_confirmation(
    controllers,
    confirming_sessions,
):

    alice_controller, bob_controller = (
        controllers
    )

    alice, bob, _, _ = confirming_sessions

    initiation = alice_controller.start()

    assert alice.state == (
        SessionState.CONFIRMING
    )

    response = bob_controller.respond(
        initiation
    )

    assert bob.state == (
        SessionState.ACTIVE
    )

    assert alice.state == (
        SessionState.CONFIRMING
    )

    alice_controller.finish(response)

    assert alice.state == (
        SessionState.ACTIVE
    )

    assert alice_controller.finished

    assert bob_controller.finished


def test_serialized_mutual_confirmation(
    controllers,
    confirming_sessions,
):

    alice_controller, bob_controller = (
        controllers
    )

    initiation = alice_controller.start()

    received_init = (
        ConfirmationMessage.from_json(
            initiation.to_bytes()
        )
    )

    response = bob_controller.respond(
        received_init
    )

    received_response = (
        ConfirmationMessage.from_json(
            response.to_bytes()
        )
    )

    alice_controller.finish(
        received_response
    )

    alice, bob, _, _ = confirming_sessions

    assert alice.state == SessionState.ACTIVE

    assert bob.state == SessionState.ACTIVE


def test_cannot_send_before_confirmation(
    confirming_sessions,
):

    alice, _, _, _ = confirming_sessions

    with pytest.raises(SessionStateError):

        alice.allocate_outgoing()


def test_cannot_receive_before_confirmation(
    confirming_sessions,
):

    alice, bob, _, _ = confirming_sessions

    incoming = bob.identity.outgoing_header(1)

    with pytest.raises(SessionStateError):

        alice.prepare_incoming(incoming)


def test_encryption_keys_match_after_confirmation(
    controllers,
    confirming_sessions,
):

    alice_controller, bob_controller = (
        controllers
    )

    alice, bob, _, _ = confirming_sessions

    initiation = alice_controller.start()

    response = bob_controller.respond(
        initiation
    )

    alice_controller.finish(response)

    header, alice_send_key = (
        alice.allocate_outgoing()
    )

    bob_receive_key = bob.prepare_incoming(
        header
    )

    assert alice_send_key == bob_receive_key

    header, bob_send_key = (
        bob.allocate_outgoing()
    )

    alice_receive_key = alice.prepare_incoming(
        header
    )

    assert bob_send_key == alice_receive_key


def test_responder_cannot_start(
    controllers,
):

    _, bob = controllers

    with pytest.raises(
        ConfirmationStateError
    ):

        bob.start()


def test_initiator_cannot_respond(
    controllers,
    initiation,
):

    alice, _ = controllers

    with pytest.raises(
        ConfirmationStateError
    ):

        alice.respond(initiation)


def test_finish_before_start(
    controllers,
    identities,
):

    alice, _ = controllers

    identity, _ = identities

    response = ConfirmationMessage(
        session_id=identity.session_id,

        role=SessionRole.RESPONDER,

        transcript_hash=TRANSCRIPT_HASH,

        proof=b"x" * 32,
    )

    with pytest.raises(
        ConfirmationStateError
    ):

        alice.finish(response)


def test_pending_session_rejected(
    confirming_sessions,
):

    alice, _, alice_keys, _ = (
        confirming_sessions
    )

    pending = SecureSession(
        alice.identity
    )

    with pytest.raises(
        ConfirmationStateError
    ):

        KeyConfirmationController(
            pending,
            alice_keys,
        )


def test_wrong_session_context_rejected(
    confirming_sessions,
):

    alice, _, _, bob_keys = (
        confirming_sessions
    )

    with pytest.raises(
        ConfirmationIdentityError
    ):

        KeyConfirmationController(
            alice,
            bob_keys,
        )


def test_mismatched_installed_keys_rejected(
    confirming_sessions,
):

    alice, _, alice_keys, _ = (
        confirming_sessions
    )

    modified = replace(
        alice_keys,

        send_key=flip_first_byte(
            alice_keys.send_key
        ),
    )

    with pytest.raises(SessionKeyError):

        KeyConfirmationController(
            alice,
            modified,
        )


def test_success_clears_confirmation_references(
    controllers,
):

    alice, bob = controllers

    initiation = alice.start()

    response = bob.respond(initiation)

    alice.finish(response)

    for controller in (alice, bob):

        assert (
            controller._local_confirmation_key
            is None
        )

        assert (
            controller._peer_confirmation_key
            is None
        )

# ==============================
# Tampering Tests
# ==============================

@pytest.mark.parametrize(
    "field, error",
    [
        ("session_id", ConfirmationIdentityError),

        ("role", ConfirmationIdentityError),

        ("transcript_hash", ConfirmationIdentityError),

        ("proof", ConfirmationAuthenticationError),
    ],
)
def test_modified_initiation_rejected(
    controllers,
    confirming_sessions,
    initiation,
    field,
    error,
):

    _, bob_controller = controllers

    _, bob_session, _, _ = (
        confirming_sessions
    )

    if field == "session_id":

        value = str(uuid.uuid4())

    elif field == "role":

        value = SessionRole.RESPONDER

    else:

        value = flip_first_byte(
            getattr(initiation, field)
        )

    modified = replace(
        initiation,

        **{field: value},
    )

    with pytest.raises(error):

        bob_controller.respond(modified)

    assert bob_session.state == (
        SessionState.CLOSED
    )

    assert bob_controller.finished

    assert (
        bob_controller._local_confirmation_key
        is None
    )

    assert (
        bob_controller._peer_confirmation_key
        is None
    )


def test_modified_response_rejected(
    controllers,
    confirming_sessions,
    initiation,
):

    alice_controller, bob_controller = (
        controllers
    )

    alice, _, _, _ = confirming_sessions

    response = bob_controller.respond(
        initiation
    )

    modified = replace(
        response,

        proof=flip_first_byte(
            response.proof
        ),
    )

    with pytest.raises(
        ConfirmationAuthenticationError
    ):

        alice_controller.finish(modified)

    assert alice.state == (
        SessionState.CLOSED
    )

    assert alice_controller.finished


def test_confirmation_reflection_rejected(
    controllers,
    initiation,
):

    alice, _ = controllers

    # Reflect the initiator's own proof back.

    with pytest.raises(
        ConfirmationIdentityError
    ):

        alice.finish(initiation)


def test_wrong_confirmation_key_rejected(
    confirming_sessions,
):

    alice, bob, alice_keys, bob_keys = (
        confirming_sessions
    )

    altered_bob_keys = replace(
        bob_keys,

        peer_confirmation_key=flip_first_byte(
            bob_keys.peer_confirmation_key
        ),
    )

    alice_controller = (
        KeyConfirmationController(
            alice,
            alice_keys,
        )
    )

    bob_controller = (
        KeyConfirmationController(
            bob,
            altered_bob_keys,
        )
    )

    initiation = alice_controller.start()

    with pytest.raises(
        ConfirmationAuthenticationError
    ):

        bob_controller.respond(initiation)

    assert bob.state == SessionState.CLOSED


# ==============================
# Replay and Lifecycle Tests
# ==============================

def test_repeated_start_rejected(
    controllers,
):

    alice, _ = controllers

    alice.start()

    with pytest.raises(
        ConfirmationStateError
    ):

        alice.start()


def test_repeated_initiation_rejected(
    controllers,
    confirming_sessions,
    initiation,
):

    _, bob_controller = controllers

    _, bob_session, _, _ = (
        confirming_sessions
    )

    bob_controller.respond(initiation)

    with pytest.raises(
        ConfirmationStateError
    ):

        bob_controller.respond(initiation)

    # Replay does not close an active session.

    assert bob_session.state == (
        SessionState.ACTIVE
    )


def test_repeated_response_rejected(
    controllers,
    confirming_sessions,
    initiation,
):

    alice_controller, bob_controller = (
        controllers
    )

    alice_session, _, _, _ = (
        confirming_sessions
    )

    response = bob_controller.respond(
        initiation
    )

    alice_controller.finish(response)

    with pytest.raises(
        ConfirmationStateError
    ):

        alice_controller.finish(response)

    assert alice_session.state == (
        SessionState.ACTIVE
    )


def test_closed_session_cannot_confirm(
    controllers,
    confirming_sessions,
    initiation,
):

    _, bob_controller = controllers

    _, bob_session, _, _ = (
        confirming_sessions
    )

    bob_session.close()

    with pytest.raises(
        ConfirmationStateError
    ):

        bob_controller.respond(initiation)

    assert bob_controller.finished

    assert (
        bob_controller._peer_confirmation_key
        is None
    )


def test_abort_closes_session(
    controllers,
    confirming_sessions,
):

    alice_controller, _ = controllers

    alice_session, _, _, _ = (
        confirming_sessions
    )

    alice_controller.start()

    alice_controller.abort()

    assert alice_session.state == (
        SessionState.CLOSED
    )

    assert alice_controller.finished

    assert (
        alice_controller._local_confirmation_key
        is None
    )


def test_abort_after_success_preserves_session(
    controllers,
    confirming_sessions,
    initiation,
):

    alice_controller, bob_controller = (
        controllers
    )

    alice_session, bob_session, _, _ = (
        confirming_sessions
    )

    response = bob_controller.respond(
        initiation
    )

    alice_controller.finish(response)

    alice_controller.abort()

    bob_controller.abort()

    assert alice_session.state == (
        SessionState.ACTIVE
    )

    assert bob_session.state == (
        SessionState.ACTIVE
    )


def test_expired_session_cannot_confirm(
    identities,
    monkeypatch,
):

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",

        lambda: 1000.0,
    )

    alice_identity, _ = identities

    session = SecureSession(
        alice_identity,

        lifetime_seconds=60,
    )

    session.begin_negotiation()

    result = HandshakeResult(
        identity=alice_identity,

        shared_secret=SHARED_SECRET,

        transcript_hash=TRANSCRIPT_HASH,
    )

    keys = establish_session_keys(
        session,
        result,
    )

    controller = KeyConfirmationController(
        session,
        keys,
    )

    controller.start()

    response = ConfirmationMessage(
        session_id=alice_identity.session_id,

        role=SessionRole.RESPONDER,

        transcript_hash=TRANSCRIPT_HASH,

        proof=generate_confirmation_proof(
            keys.peer_confirmation_key,

            SessionRole.RESPONDER,

            TRANSCRIPT_HASH,
        ),
    )

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",

        lambda: 1060.0,
    )

    with pytest.raises(
        ConfirmationStateError
    ):

        controller.finish(response)

    assert session.state == (
        SessionState.EXPIRED
    )

    assert controller.finished

    assert (
        controller._local_confirmation_key
        is None
    )

# ==============================
# Full Handshake Integration
# ==============================

@pytest.fixture
def established_sessions(identities):

    alice_identity, bob_identity = identities

    alice_private, alice_public = (
        generate_ed25519_keypair()
    )

    bob_private, bob_public = (
        generate_ed25519_keypair()
    )

    alice_session = SecureSession(
        alice_identity
    )

    bob_session = SecureSession(
        bob_identity
    )

    alice_registry = SessionRegistry(
        local_user_id=(
            alice_identity.local_user_id
        ),

        local_device_id=(
            alice_identity.local_device_id
        ),
    )

    bob_registry = SessionRegistry(
        local_user_id=(
            bob_identity.local_user_id
        ),

        local_device_id=(
            bob_identity.local_device_id
        ),
    )

    # Phase 2-2-2:
    # Authenticated X25519 Key Exchange

    initiator = InitiatorHandshake(
        alice_session,

        alice_registry,

        alice_private,

        bob_public,
    )

    initiation = initiator.start()

    received_init = HandshakeMessage.from_json(
        initiation.to_bytes()
    )

    response, bob_result = (
        respond_to_handshake(
            received_init,

            bob_session,

            bob_registry,

            bob_private,

            alice_public,
        )
    )

    received_response = (
        HandshakeMessage.from_json(
            response.to_bytes()
        )
    )

    alice_result = initiator.finish(
        received_response
    )

    # Phase 2-2-3:
    # Directional Session Key Derivation

    alice_keys = establish_session_keys(
        alice_session,

        alice_result,
    )

    bob_keys = establish_session_keys(
        bob_session,

        bob_result,
    )

    # Phase 2-2-4:
    # Mutual Key Confirmation

    alice_confirmation = (
        KeyConfirmationController(
            alice_session,

            alice_keys,
        )
    )

    bob_confirmation = (
        KeyConfirmationController(
            bob_session,

            bob_keys,
        )
    )

    del alice_result
    del bob_result
    del alice_keys
    del bob_keys

    init_proof = alice_confirmation.start()

    received_proof = ConfirmationMessage.from_json(
        init_proof.to_bytes()
    )

    response_proof = bob_confirmation.respond(
        received_proof
    )

    received_response_proof = (
        ConfirmationMessage.from_json(
            response_proof.to_bytes()
        )
    )

    alice_confirmation.finish(
        received_response_proof
    )

    return (
        alice_session,
        bob_session,

        alice_private,
        alice_public,

        bob_private,
        bob_public,
    )


def test_full_authenticated_session(
    established_sessions,
):

    alice, bob, *_ = established_sessions

    assert alice.state == SessionState.ACTIVE

    assert bob.state == SessionState.ACTIVE

    assert alice.session_id == bob.session_id

    header, send_key = (
        alice.allocate_outgoing()
    )

    receive_key = bob.prepare_incoming(
        header
    )

    assert send_key == receive_key


# ==============================
# Test-only Messaging Helpers
# ==============================

def send_test_message(
    session,
    signing_private_key,
    plaintext,
):

    header, key = session.allocate_outgoing()

    nonce, ciphertext = encrypt_message(
        key,

        plaintext,

        build_aad(header),
    )

    signature = sign_message(
        signing_private_key,

        build_signature_input(
            header,
            nonce,
            ciphertext,
        ),
    )

    return SecureMessageEnvelope(
        header=header,

        nonce=nonce,

        ciphertext=ciphertext,

        signature=signature,
    )


def receive_test_message(
    session,
    signing_public_key,
    envelope,
):

    key = session.prepare_incoming(
        envelope.header
    )

    verified = verify_signature(
        signing_public_key,

        build_envelope_signature_input(
            envelope
        ),

        envelope.signature,
    )

    if not verified:
        raise AssertionError(
            "invalid message signature"
        )

    plaintext = decrypt_message(
        key,

        envelope.nonce,

        envelope.ciphertext,

        build_aad(envelope.header),
    )

    session.commit_incoming(
        envelope.header
    )

    return plaintext


def test_confirmed_session_bidirectional_messaging(
    established_sessions,
):

    (
        alice,
        bob,

        alice_private,
        alice_public,

        bob_private,
        bob_public,
    ) = established_sessions

    # Alice -> Bob

    message_a = send_test_message(
        alice,

        alice_private,

        b"Hello Bob",
    )

    received_a = receive_test_message(
        bob,

        alice_public,

        message_a,
    )

    assert received_a == b"Hello Bob"

    assert message_a.header.sequence == 1

    # Bob -> Alice

    message_b = send_test_message(
        bob,

        bob_private,

        b"Hello Alice",
    )

    received_b = receive_test_message(
        alice,

        bob_public,

        message_b,
    )

    assert received_b == b"Hello Alice"

    assert message_b.header.sequence == 1

    assert alice.highest_received_sequence == 1

    assert bob.highest_received_sequence == 1


def test_confirmed_session_rejects_message_replay(
    established_sessions,
):

    (
        alice,
        bob,

        alice_private,
        alice_public,

        _,
        _,
    ) = established_sessions

    message = send_test_message(
        alice,

        alice_private,

        b"Replay protection test",
    )

    receive_test_message(
        bob,

        alice_public,

        message,
    )

    with pytest.raises(ReplayRejectedError):

        receive_test_message(
            bob,

            alice_public,

            message,
        )

    assert bob.highest_received_sequence == 1

