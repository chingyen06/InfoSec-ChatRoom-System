import uuid

from dataclasses import replace

import pytest

from client.crypto.key_manager import (
    generate_ed25519_keypair,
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

    sign_handshake_message,
    verify_handshake_message,
    compute_transcript_hash,

    HandshakeValidationError,
    HandshakeAuthenticationError,
    HandshakeIdentityError,
    HandshakeStateError,
    DuplicateSessionError,
    DuplicateJSONKeyError,
    KeyAgreementError,
    SessionStateError,
)


@pytest.fixture
def alice_keys():

    return generate_ed25519_keypair()


@pytest.fixture
def bob_keys():

    return generate_ed25519_keypair()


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
def sessions(identities):

    alice, bob = identities

    return (
        SecureSession(alice),
        SecureSession(bob),
    )


@pytest.fixture
def registries(identities):

    alice, bob = identities

    return (
        SessionRegistry(
            local_user_id=alice.local_user_id,
            local_device_id=alice.local_device_id,
        ),

        SessionRegistry(
            local_user_id=bob.local_user_id,
            local_device_id=bob.local_device_id,
        ),
    )


@pytest.fixture
def initiator(
    sessions,
    registries,
    alice_keys,
    bob_keys,
):

    alice_session, _ = sessions

    alice_registry, _ = registries

    alice_private, _ = alice_keys

    _, bob_public = bob_keys

    return InitiatorHandshake(
        alice_session,
        alice_registry,
        alice_private,
        bob_public,
    )


@pytest.fixture
def initiation(initiator):

    return initiator.start()


@pytest.fixture
def responder(
    sessions,
    registries,
    alice_keys,
    bob_keys,
):

    _, bob_session = sessions

    _, bob_registry = registries

    _, alice_public = alice_keys

    bob_private, _ = bob_keys

    def respond(message):

        return respond_to_handshake(
            message,

            bob_session,

            bob_registry,

            bob_private,

            alice_public,
        )

    return respond


@pytest.fixture
def response(initiation, responder):

    message, _ = responder(initiation)

    return message


def flip_first_byte(value):

    return (
        bytes([value[0] ^ 1])
        + value[1:]
    )

# ==============================
# Handshake Message Tests
# ==============================

def test_valid_initiation(initiation):

    assert initiation.type == "init"

    assert initiation.version == 2

    assert initiation.init_hash is None

    assert len(
        initiation.ephemeral_public_key
    ) == 32

    assert len(initiation.signature) == 64


def test_valid_response(response):

    assert response.type == "response"

    assert len(response.init_hash) == 32


def test_handshake_round_trip(initiation):

    restored = HandshakeMessage.from_json(
        initiation.to_bytes()
    )

    assert restored == initiation


def test_response_round_trip(response):

    restored = HandshakeMessage.from_json(
        response.to_bytes()
    )

    assert restored == response


@pytest.mark.parametrize(
    "version",
    [1, 3, True, 2.0, "2", None],
)
def test_invalid_version_rejected(
    initiation,
    version,
):

    with pytest.raises(
        HandshakeValidationError
    ):

        replace(
            initiation,
            version=version,
        )


@pytest.mark.parametrize(
    "message_type",
    ["message", "unknown", "", None],
)
def test_invalid_type_rejected(
    initiation,
    message_type,
):

    with pytest.raises(
        HandshakeValidationError
    ):

        replace(
            initiation,
            type=message_type,
        )


def test_invalid_ephemeral_key_length(
    initiation,
):

    with pytest.raises(
        HandshakeValidationError
    ):

        replace(
            initiation,
            ephemeral_public_key=b"x" * 31,
        )


def test_invalid_signature_length(
    initiation,
):

    with pytest.raises(
        HandshakeValidationError
    ):

        replace(
            initiation,
            signature=b"x" * 63,
        )


def test_init_hash_forbidden_in_init(
    initiation,
):

    with pytest.raises(
        HandshakeValidationError
    ):

        replace(
            initiation,
            init_hash=b"x" * 32,
        )


def test_response_requires_init_hash(
    response,
):

    with pytest.raises(
        HandshakeValidationError
    ):

        replace(
            response,
            init_hash=None,
        )


def test_missing_field_rejected(
    initiation,
):

    data = initiation.to_dict()

    del data["session_id"]

    with pytest.raises(
        HandshakeValidationError
    ):

        HandshakeMessage.from_dict(data)


def test_unknown_field_rejected(
    initiation,
):

    data = initiation.to_dict()

    data["unknown"] = True

    with pytest.raises(
        HandshakeValidationError
    ):

        HandshakeMessage.from_dict(data)


def test_invalid_base64_rejected(
    initiation,
):

    data = initiation.to_dict()

    data["ephemeral_public_key"] = "invalid!"

    with pytest.raises(
        HandshakeValidationError
    ):

        HandshakeMessage.from_dict(data)


def test_duplicate_json_field_rejected(
    initiation,
):

    raw = initiation.to_bytes()

    raw = raw[:-1] + b',"version":2}'

    with pytest.raises(DuplicateJSONKeyError):

        HandshakeMessage.from_json(raw)

# ==============================
# Key Exchange Tests
# ==============================

def test_successful_key_exchange(
    initiator,
    initiation,
    responder,
):

    response, bob_result = (
        responder(initiation)
    )

    alice_result = initiator.finish(
        response
    )

    assert (
        alice_result.shared_secret
        == bob_result.shared_secret
    )

    assert (
        alice_result.transcript_hash
        == bob_result.transcript_hash
    )

    assert len(
        alice_result.shared_secret
    ) == 32

    assert len(
        alice_result.transcript_hash
    ) == 32


def test_serialized_key_exchange(
    initiator,
    initiation,
    responder,
):

    received_init = (
        HandshakeMessage.from_json(
            initiation.to_bytes()
        )
    )

    response, bob_result = (
        responder(received_init)
    )

    received_response = (
        HandshakeMessage.from_json(
            response.to_bytes()
        )
    )

    alice_result = initiator.finish(
        received_response
    )

    assert (
        alice_result.shared_secret
        == bob_result.shared_secret
    )

    assert (
        alice_result.transcript_hash
        == bob_result.transcript_hash
    )


def test_handshake_keeps_negotiating_state(
    initiator,
    initiation,
    responder,
    sessions,
):

    alice, bob = sessions

    response, _ = responder(initiation)

    initiator.finish(response)

    assert alice.state == (
        SessionState.NEGOTIATING
    )

    assert bob.state == (
        SessionState.NEGOTIATING
    )

    with pytest.raises(SessionStateError):

        alice.allocate_outgoing()


def test_valid_init_signature(
    initiation,
    alice_keys,
):

    _, alice_public = alice_keys

    verify_handshake_message(
        initiation,
        alice_public,
    )


def test_valid_response_signature(
    response,
    bob_keys,
):

    _, bob_public = bob_keys

    verify_handshake_message(
        response,
        bob_public,
    )


def test_wrong_signing_key_rejected(
    initiation,
):

    _, wrong_public = (
        generate_ed25519_keypair()
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        verify_handshake_message(
            initiation,
            wrong_public,
        )


def test_distinct_ephemeral_public_keys(
    initiation,
    response,
):

    assert (
        initiation.ephemeral_public_key
        != response.ephemeral_public_key
    )


def test_invalid_x25519_public_key(
    initiation,
    responder,
    alice_keys,
):

    alice_private, _ = alice_keys

    invalid = replace(
        initiation,

        ephemeral_public_key=b"\x00" * 32,
    )

    # Valid signature, invalid X25519 key.

    invalid = sign_handshake_message(
        invalid,
        alice_private,
    )

    with pytest.raises(KeyAgreementError):

        responder(invalid)

# ==============================
# Tampering Tests
# ==============================

@pytest.mark.parametrize(
    "field",
    [
        "session_id",
        "initiator_user_id",
        "initiator_device_id",
        "responder_user_id",
        "responder_device_id",
    ],
)
def test_identity_tampering_rejected(
    initiation,
    responder,
    field,
):

    modified = replace(
        initiation,

        **{field: str(uuid.uuid4())},
    )

    with pytest.raises(
        HandshakeIdentityError
    ):

        responder(modified)


def test_init_public_key_tampering(
    initiation,
    responder,
):

    modified = replace(
        initiation,

        ephemeral_public_key=flip_first_byte(
            initiation.ephemeral_public_key
        ),
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        responder(modified)


def test_init_signature_tampering(
    initiation,
    responder,
):

    modified = replace(
        initiation,

        signature=flip_first_byte(
            initiation.signature
        ),
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        responder(modified)


def test_response_public_key_tampering(
    initiator,
    response,
):

    modified = replace(
        response,

        ephemeral_public_key=flip_first_byte(
            response.ephemeral_public_key
        ),
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        initiator.finish(modified)


def test_response_signature_tampering(
    initiator,
    response,
):

    modified = replace(
        response,

        signature=flip_first_byte(
            response.signature
        ),
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        initiator.finish(modified)


def test_response_init_hash_tampering(
    initiator,
    response,
):

    modified = replace(
        response,

        init_hash=flip_first_byte(
            response.init_hash
        ),
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        initiator.finish(modified)


def test_signed_response_wrong_init_hash(
    initiator,
    response,
    bob_keys,
):

    bob_private, _ = bob_keys

    modified = replace(
        response,

        init_hash=flip_first_byte(
            response.init_hash
        ),
    )

    modified = sign_handshake_message(
        modified,
        bob_private,
    )

    # Signature is valid but response belongs
    # to a different initiation.

    with pytest.raises(
        HandshakeIdentityError
    ):

        initiator.finish(modified)


def test_transcript_hash_consistency(
    initiation,
    response,
):

    first = compute_transcript_hash(
        initiation,
        response,
    )

    second = compute_transcript_hash(
        HandshakeMessage.from_json(
            initiation.to_bytes()
        ),

        HandshakeMessage.from_json(
            response.to_bytes()
        ),
    )

    assert first == second

# ==============================
# Replay and Lifecycle Tests
# ==============================

def test_replayed_initiation_rejected(
    initiation,
    responder,
    identities,
    registries,
    alice_keys,
    bob_keys,
):

    responder(initiation)

    _, bob_identity = identities

    _, bob_registry = registries

    _, alice_public = alice_keys

    bob_private, _ = bob_keys

    replacement = SecureSession(
        bob_identity
    )

    with pytest.raises(
        DuplicateSessionError
    ):

        respond_to_handshake(
            initiation,

            replacement,

            bob_registry,

            bob_private,

            alice_public,
        )


def test_replayed_response_rejected(
    initiator,
    response,
):

    initiator.finish(response)

    with pytest.raises(
        HandshakeStateError
    ):

        initiator.finish(response)


def test_repeated_start_rejected(
    initiator,
):

    initiator.start()

    with pytest.raises(
        HandshakeStateError
    ):

        initiator.start()


def test_finish_before_start_rejected(
    identities,
    alice_keys,
    bob_keys,
    response,
):

    alice_identity, _ = identities

    alice_private, _ = alice_keys

    _, bob_public = bob_keys

    session = SecureSession(
        alice_identity
    )

    registry = SessionRegistry(
        local_user_id=(
            alice_identity.local_user_id
        ),

        local_device_id=(
            alice_identity.local_device_id
        ),
    )

    controller = InitiatorHandshake(
        session,
        registry,
        alice_private,
        bob_public,
    )

    with pytest.raises(
        HandshakeStateError
    ):

        controller.finish(response)


def test_failed_response_closes_session(
    initiator,
    response,
    sessions,
):

    alice, _ = sessions

    modified = replace(
        response,

        signature=flip_first_byte(
            response.signature
        ),
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        initiator.finish(modified)

    assert alice.state == (
        SessionState.CLOSED
    )

    assert (
        initiator._ephemeral_private_key
        is None
    )


def test_success_clears_ephemeral_reference(
    initiator,
    response,
):

    initiator.finish(response)

    assert (
        initiator._ephemeral_private_key
        is None
    )


def test_invalid_init_does_not_register_session(
    initiation,
    responder,
    registries,
    sessions,
):

    _, bob_registry = registries

    _, bob_session = sessions

    modified = replace(
        initiation,

        signature=flip_first_byte(
            initiation.signature
        ),
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        responder(modified)

    assert len(bob_registry) == 0

    assert bob_session.state == (
        SessionState.PENDING
    )


def test_abort_clears_handshake(
    initiator,
    sessions,
):

    alice, _ = sessions

    initiator.start()

    initiator.abort()

    assert alice.state == (
        SessionState.CLOSED
    )

    assert (
        initiator._ephemeral_private_key
        is None
    )

    with pytest.raises(
        HandshakeStateError
    ):

        initiator.start()


def test_closed_session_cannot_finish(
    initiator,
    response,
    sessions,
):

    alice, _ = sessions

    alice.close()

    with pytest.raises(
        HandshakeStateError
    ):

        initiator.finish(response)