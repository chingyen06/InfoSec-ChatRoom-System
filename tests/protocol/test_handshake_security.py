import uuid

from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor

import pytest

from client.crypto.key_manager import (
    generate_ed25519_keypair,
    generate_x25519_keypair,
    serialize_public_key,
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

    establish_session_keys,

    ConfirmationMessage,
    KeyConfirmationController,

    HandshakeAuthenticationError,
    HandshakeIdentityError,
    HandshakeValidationError,
    HandshakeStateError,

    ConfirmationAuthenticationError,
    ConfirmationIdentityError,
    ConfirmationValidationError,
    ConfirmationStateError,

    SessionStateError,
    DuplicateSessionError,
    DuplicateJSONKeyError,
)


@pytest.fixture
def signing_keys():

    return (
        generate_ed25519_keypair(),
        generate_ed25519_keypair(),
    )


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


def create_registry(identity):

    return SessionRegistry(
        local_user_id=identity.local_user_id,
        local_device_id=identity.local_device_id,
    )


def flip_first_byte(value: bytes) -> bytes:

    return (
        bytes([value[0] ^ 1])
        + value[1:]
    )


@pytest.fixture
def pending_handshake(
    identities,
    signing_keys,
):

    alice_identity, bob_identity = identities

    alice_keys, bob_keys = signing_keys

    alice_private, alice_public = alice_keys
    bob_private, bob_public = bob_keys

    alice = SecureSession(alice_identity)
    bob = SecureSession(bob_identity)

    alice_registry = create_registry(
        alice_identity
    )

    bob_registry = create_registry(
        bob_identity
    )

    initiator = InitiatorHandshake(
        alice,
        alice_registry,
        alice_private,
        bob_public,
    )

    initiation = initiator.start()

    return {
        "alice": alice,
        "bob": bob,

        "alice_registry": alice_registry,
        "bob_registry": bob_registry,

        "alice_private": alice_private,
        "alice_public": alice_public,

        "bob_private": bob_private,
        "bob_public": bob_public,

        "initiator": initiator,
        "initiation": initiation,
    }


def respond(context, initiation=None):

    if initiation is None:
        initiation = context["initiation"]

    return respond_to_handshake(
        initiation,

        context["bob"],
        context["bob_registry"],

        context["bob_private"],
        context["alice_public"],
    )


@pytest.fixture
def confirming(pending_handshake):

    context = pending_handshake

    response, bob_result = respond(context)

    alice_result = context["initiator"].finish(
        response
    )

    alice_keys = establish_session_keys(
        context["alice"],
        alice_result,
    )

    bob_keys = establish_session_keys(
        context["bob"],
        bob_result,
    )

    return {
        **context,

        "response": response,

        "alice_keys": alice_keys,
        "bob_keys": bob_keys,
    }


def create_controllers(context):

    alice_controller = KeyConfirmationController(
        context["alice"],
        context["alice_keys"],
    )

    bob_controller = KeyConfirmationController(
        context["bob"],
        context["bob_keys"],
    )

    return alice_controller, bob_controller

# ==============================
# HS-01 / HS-02
# MITM and Public Key Substitution
# ==============================

def test_mitm_ephemeral_key_substitution(
    pending_handshake,
):

    context = pending_handshake

    _, attacker_public = (
        generate_x25519_keypair()
    )

    modified = replace(
        context["initiation"],

        ephemeral_public_key=(
            serialize_public_key(
                attacker_public
            )
        ),
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        respond(context, modified)

    assert len(context["bob_registry"]) == 0

    assert context["bob"].state == (
        SessionState.PENDING
    )


def test_attacker_resigning_handshake_rejected(
    pending_handshake,
):

    context = pending_handshake

    attacker_private, _ = (
        generate_ed25519_keypair()
    )

    _, attacker_public = (
        generate_x25519_keypair()
    )

    modified = replace(
        context["initiation"],

        ephemeral_public_key=(
            serialize_public_key(
                attacker_public
            )
        ),
    )

    modified = sign_handshake_message(
        modified,
        attacker_private,
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        respond(context, modified)

    assert len(context["bob_registry"]) == 0


def test_mitm_response_key_substitution(
    pending_handshake,
):

    context = pending_handshake

    response, _ = respond(context)

    _, attacker_public = (
        generate_x25519_keypair()
    )

    modified = replace(
        response,

        ephemeral_public_key=(
            serialize_public_key(
                attacker_public
            )
        ),
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        context["initiator"].finish(
            modified
        )

    assert context["alice"].state == (
        SessionState.CLOSED
    )


def test_untrusted_identity_key_rejected(
    pending_handshake,
):

    context = pending_handshake

    _, wrong_public_key = (
        generate_ed25519_keypair()
    )

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        respond_to_handshake(
            context["initiation"],

            context["bob"],
            context["bob_registry"],

            context["bob_private"],

            wrong_public_key,
        )

    assert len(context["bob_registry"]) == 0

# ==============================
# HS-03
# Unknown Key-share
# ==============================

@pytest.mark.parametrize(
    "field",
    [
        "initiator_user_id",
        "initiator_device_id",
        "responder_user_id",
        "responder_device_id",
    ],
)
def test_signed_identity_mismatch_rejected(
    pending_handshake,
    field,
):

    context = pending_handshake

    modified = replace(
        context["initiation"],

        **{
            field: str(uuid.uuid4())
        },
    )

    # Deliberately use a valid signature.
    modified = sign_handshake_message(
        modified,
        context["alice_private"],
    )

    with pytest.raises(
        HandshakeIdentityError
    ):

        respond(context, modified)

    assert len(context["bob_registry"]) == 0


def test_signed_response_identity_mismatch(
    pending_handshake,
):

    context = pending_handshake

    response, _ = respond(context)

    modified = replace(
        response,

        responder_device_id=str(uuid.uuid4()),
    )

    modified = sign_handshake_message(
        modified,
        context["bob_private"],
    )

    with pytest.raises(
        HandshakeIdentityError
    ):

        context["initiator"].finish(
            modified
        )

    assert context["alice"].state == (
        SessionState.CLOSED
    )


# ==============================
# HS-04
# Reflection Attack
# ==============================

def test_handshake_init_reflection_rejected(
    pending_handshake,
):

    context = pending_handshake

    with pytest.raises(
        HandshakeValidationError
    ):

        context["initiator"].finish(
            context["initiation"]
        )

    assert context["alice"].state == (
        SessionState.CLOSED
    )


def test_confirmation_reflection_rejected(
    confirming,
):

    alice_controller, _ = (
        create_controllers(confirming)
    )

    proof = alice_controller.start()

    with pytest.raises(
        ConfirmationIdentityError
    ):

        alice_controller.finish(proof)

    assert confirming["alice"].state == (
        SessionState.CLOSED
    )


def test_reflected_proof_with_modified_role(
    confirming,
):

    alice_controller, _ = (
        create_controllers(confirming)
    )

    proof = alice_controller.start()

    modified = replace(
        proof,

        role=SessionRole.RESPONDER,
    )

    # Role metadata now matches, but the
    # HMAC proof uses the wrong key/domain.

    with pytest.raises(
        ConfirmationAuthenticationError
    ):

        alice_controller.finish(modified)

    assert confirming["alice"].state == (
        SessionState.CLOSED
    )

def create_new_handshake(
    old_context,
    *,
    reuse_session_id=False,
):

    old_identity = (
        old_context["alice"].identity
    )

    session_id = (
        old_identity.session_id
        if reuse_session_id
        else str(uuid.uuid4())
    )

    alice_identity = replace(
        old_identity,

        session_id=session_id,
    )

    bob_identity = replace(
        old_context["bob"].identity,

        session_id=session_id,
    )

    alice = SecureSession(alice_identity)
    bob = SecureSession(bob_identity)

    alice_registry = create_registry(
        alice_identity
    )

    bob_registry = create_registry(
        bob_identity
    )

    initiator = InitiatorHandshake(
        alice,

        alice_registry,

        old_context["alice_private"],

        old_context["bob_public"],
    )

    return {
        **old_context,

        "alice": alice,
        "bob": bob,

        "alice_registry": alice_registry,
        "bob_registry": bob_registry,

        "initiator": initiator,

        "initiation": initiator.start(),
    }

# ==============================
# HS-05
# Cross-session Replay
# ==============================

def test_replayed_init_in_same_registry(
    pending_handshake,
):

    context = pending_handshake

    respond(context)

    duplicate_session = SecureSession(
        context["bob"].identity
    )

    with pytest.raises(
        DuplicateSessionError
    ):

        respond_to_handshake(
            context["initiation"],

            duplicate_session,

            context["bob_registry"],

            context["bob_private"],

            context["alice_public"],
        )


def test_old_response_rejected_by_new_session(
    pending_handshake,
):

    old_response, _ = respond(
        pending_handshake
    )

    new_context = create_new_handshake(
        pending_handshake
    )

    with pytest.raises(
        HandshakeIdentityError
    ):

        new_context["initiator"].finish(
            old_response
        )

    assert new_context["alice"].state == (
        SessionState.CLOSED
    )


def test_old_response_with_reused_session_id(
    pending_handshake,
):

    old_response, _ = respond(
        pending_handshake
    )

    # Simulate loss of in-memory registry state.
    new_context = create_new_handshake(
        pending_handshake,

        reuse_session_id=True,
    )

    # Session identifiers match, but the
    # original INIT and ephemeral key differ.

    with pytest.raises(
        HandshakeIdentityError
    ):

        new_context["initiator"].finish(
            old_response
        )

    assert new_context["alice"].state == (
        SessionState.CLOSED
    )


def test_cross_session_confirmation_rejected(
    confirming,
):

    old_alice, _ = create_controllers(
        confirming
    )

    old_proof = old_alice.start()

    new_context = create_new_handshake(
        confirming
    )

    _, new_bob_result = respond(
        new_context
    )

    new_bob_keys = establish_session_keys(
        new_context["bob"],

        new_bob_result,
    )

    new_bob_controller = (
        KeyConfirmationController(
            new_context["bob"],

            new_bob_keys,
        )
    )

    with pytest.raises(
        ConfirmationIdentityError
    ):

        new_bob_controller.respond(
            old_proof
        )


def test_rewrapped_old_proof_rejected(
    confirming,
):

    old_alice, _ = create_controllers(
        confirming
    )

    old_proof = old_alice.start()

    new_context = create_new_handshake(
        confirming
    )

    _, new_bob_result = respond(
        new_context
    )

    new_keys = establish_session_keys(
        new_context["bob"],

        new_bob_result,
    )

    controller = KeyConfirmationController(
        new_context["bob"],

        new_keys,
    )

    # Replace all context fields with valid
    # values but retain the old HMAC proof.

    modified = replace(
        old_proof,

        session_id=new_keys.session_id,

        transcript_hash=(
            new_keys.transcript_hash
        ),
    )

    with pytest.raises(
        ConfirmationAuthenticationError
    ):

        controller.respond(modified)

    assert new_context["bob"].state == (
        SessionState.CLOSED
    )


def test_replayed_init_after_registry_restart(
    confirming,
):

    old_alice, _ = create_controllers(
        confirming
    )

    old_proof = old_alice.start()

    # Simulate responder restart. The old
    # in-memory session registry is lost.

    identity = confirming["bob"].identity

    restarted_bob = SecureSession(identity)

    restarted_registry = create_registry(
        identity
    )

    _, restarted_result = respond_to_handshake(
        confirming["initiation"],

        restarted_bob,

        restarted_registry,

        confirming["bob_private"],

        confirming["alice_public"],
    )

    restarted_keys = establish_session_keys(
        restarted_bob,

        restarted_result,
    )

    controller = KeyConfirmationController(
        restarted_bob,

        restarted_keys,
    )

    # An old INIT may allocate new state,
    # but its old confirmation proof is invalid.

    assert (
        restarted_keys.transcript_hash
        != old_proof.transcript_hash
    )

    with pytest.raises(
        ConfirmationIdentityError
    ):

        controller.respond(old_proof)

    assert restarted_bob.state == (
        SessionState.CLOSED
    )

# ==============================
# HS-06
# Transcript Tampering
# ==============================

def test_valid_signature_wrong_init_hash(
    pending_handshake,
):

    context = pending_handshake

    response, _ = respond(context)

    modified = replace(
        response,

        init_hash=flip_first_byte(
            response.init_hash
        ),
    )

    modified = sign_handshake_message(
        modified,

        context["bob_private"],
    )

    with pytest.raises(
        HandshakeIdentityError
    ):

        context["initiator"].finish(
            modified
        )


def test_modified_confirmation_transcript(
    confirming,
):

    alice_controller, bob_controller = (
        create_controllers(confirming)
    )

    proof = alice_controller.start()

    modified = replace(
        proof,

        transcript_hash=flip_first_byte(
            proof.transcript_hash
        ),
    )

    with pytest.raises(
        ConfirmationIdentityError
    ):

        bob_controller.respond(modified)

    assert confirming["bob"].state == (
        SessionState.CLOSED
    )


# ==============================
# HS-07
# Protocol Downgrade
# ==============================

@pytest.mark.parametrize(
    "version",
    [0, 1, 3, True, "2"],
)
def test_handshake_downgrade_rejected(
    pending_handshake,
    version,
):

    data = (
        pending_handshake["initiation"]
        .to_dict()
    )

    data["version"] = version

    with pytest.raises(
        HandshakeValidationError
    ):

        HandshakeMessage.from_dict(data)


@pytest.mark.parametrize(
    "version",
    [0, 1, 3, True, "2"],
)
def test_confirmation_downgrade_rejected(
    confirming,
    version,
):

    alice_controller, _ = (
        create_controllers(confirming)
    )

    proof = alice_controller.start()

    data = proof.to_dict()

    data["version"] = version

    with pytest.raises(
        ConfirmationValidationError
    ):

        ConfirmationMessage.from_dict(
            data
        )


def test_duplicate_handshake_version_rejected(
    pending_handshake,
):

    raw = (
        pending_handshake["initiation"]
        .to_bytes()
    )

    modified = (
        raw[:-1]
        + b',"version":1}'
    )

    with pytest.raises(
        DuplicateJSONKeyError
    ):

        HandshakeMessage.from_json(
            modified
        )

# ==============================
# HS-08
# Premature Activation
# ==============================

def test_direct_activation_rejected(
    confirming,
):

    alice = confirming["alice"]

    with pytest.raises(SessionStateError):

        alice.mark_key_confirmation_complete()

    assert alice.state == (
        SessionState.CONFIRMING
    )


def test_fake_confirmation_owner_rejected(
    confirming,
):

    alice = confirming["alice"]

    with pytest.raises(SessionStateError):

        alice.mark_key_confirmation_complete(
            owner=object()
        )

    assert alice.state == (
        SessionState.CONFIRMING
    )


def test_activation_without_peer_proof_rejected(
    confirming,
):

    alice_controller, _ = (
        create_controllers(confirming)
    )

    alice_controller.start()

    alice = confirming["alice"]

    with pytest.raises(SessionStateError):

        alice.mark_key_confirmation_complete()

    with pytest.raises(SessionStateError):

        alice.allocate_outgoing()

    assert alice.state == (
        SessionState.CONFIRMING
    )


# ==============================
# HS-09
# Controller Ownership
# ==============================

def test_duplicate_confirmation_controller_rejected(
    confirming,
):

    alice = confirming["alice"]

    alice_keys = confirming["alice_keys"]

    original = KeyConfirmationController(
        alice,
        alice_keys,
    )

    with pytest.raises(SessionStateError):

        KeyConfirmationController(
            alice,
            alice_keys,
        )

    assert alice.state == (
        SessionState.CONFIRMING
    )

    # The original controller remains usable.

    assert (
        original.start().role
        == SessionRole.INITIATOR
    )


def test_concurrent_controller_creation(
    confirming,
):

    alice = confirming["alice"]

    alice_keys = confirming["alice_keys"]

    def create(_):

        try:

            return KeyConfirmationController(
                alice,
                alice_keys,
            )

        except SessionStateError:

            return None

    with ThreadPoolExecutor(
        max_workers=8
    ) as executor:

        results = list(
            executor.map(
                create,
                range(16),
            )
        )

    successful = [
        item
        for item in results
        if item is not None
    ]

    assert len(successful) == 1

    assert alice.state == (
        SessionState.CONFIRMING
    )

    successful[0].abort()

    assert alice.state == (
        SessionState.CLOSED
    )


def test_duplicate_controller_does_not_break_handshake(
    confirming,
):

    alice_controller, bob_controller = (
        create_controllers(confirming)
    )

    with pytest.raises(SessionStateError):

        KeyConfirmationController(
            confirming["bob"],

            confirming["bob_keys"],
        )

    init_proof = alice_controller.start()

    response = bob_controller.respond(
        init_proof
    )

    alice_controller.finish(response)

    assert confirming["alice"].state == (
        SessionState.ACTIVE
    )

    assert confirming["bob"].state == (
        SessionState.ACTIVE
    )


def test_ownership_consumed_after_activation(
    confirming,
):

    alice_controller, bob_controller = (
        create_controllers(confirming)
    )

    owner = alice_controller._owner

    response = bob_controller.respond(
        alice_controller.start()
    )

    alice_controller.finish(response)

    alice = confirming["alice"]

    assert alice._confirmation_owner is None

    assert alice_controller._owner is None

    with pytest.raises(SessionStateError):

        alice.mark_key_confirmation_complete(
            owner=owner
        )

    assert alice.state == (
        SessionState.ACTIVE
    )


def test_confirmation_owner_cannot_be_reused_after_close(
    confirming,
):

    alice_controller, _ = (
        create_controllers(confirming)
    )

    owner = alice_controller._owner

    alice_controller.abort()

    alice = confirming["alice"]

    assert alice._confirmation_owner is None

    with pytest.raises(SessionStateError):

        alice.mark_key_confirmation_complete(
            owner=owner
        )

    assert alice.state == (
        SessionState.CLOSED
    )

# ==============================
# HS-10
# Expiration and Cancellation
# ==============================

def test_closed_session_rejects_valid_response(
    pending_handshake,
):

    context = pending_handshake

    response, _ = respond(context)

    context["alice"].close()

    with pytest.raises(
        HandshakeStateError
    ):

        context["initiator"].finish(
            response
        )

    assert context["alice"].state == (
        SessionState.CLOSED
    )

    assert (
        context["initiator"]
        ._ephemeral_private_key is None
    )


def test_aborted_handshake_rejects_response(
    pending_handshake,
):

    context = pending_handshake

    response, _ = respond(context)

    context["initiator"].abort()

    with pytest.raises(
        HandshakeStateError
    ):

        context["initiator"].finish(
            response
        )

    assert context["alice"].state == (
        SessionState.CLOSED
    )


def test_expired_handshake_rejects_response(
    identities,
    signing_keys,
    monkeypatch,
):

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",

        lambda: 1000.0,
    )

    alice_identity, bob_identity = identities

    alice_keys, bob_keys = signing_keys

    alice_private, alice_public = alice_keys

    bob_private, bob_public = bob_keys

    alice = SecureSession(
        alice_identity,
        lifetime_seconds=10,
    )

    bob = SecureSession(
        bob_identity,
        lifetime_seconds=60,
    )

    initiator = InitiatorHandshake(
        alice,

        create_registry(alice_identity),

        alice_private,

        bob_public,
    )

    initiation = initiator.start()

    response, _ = respond_to_handshake(
        initiation,

        bob,

        create_registry(bob_identity),

        bob_private,

        alice_public,
    )

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",

        lambda: 1010.0,
    )

    with pytest.raises(
        HandshakeStateError
    ):

        initiator.finish(response)

    assert alice.state == (
        SessionState.EXPIRED
    )

    assert (
        initiator._ephemeral_private_key
        is None
    )


def test_closed_session_rejects_valid_confirmation(
    confirming,
):

    alice_controller, bob_controller = (
        create_controllers(confirming)
    )

    response = bob_controller.respond(
        alice_controller.start()
    )

    confirming["alice"].close()

    with pytest.raises(
        ConfirmationStateError
    ):

        alice_controller.finish(response)

    assert confirming["alice"].state == (
        SessionState.CLOSED
    )

    assert (
        alice_controller._local_confirmation_key
        is None
    )

    assert confirming["alice"]._confirmation_owner is None


def test_lost_final_confirmation(
    confirming,
):

    alice_controller, bob_controller = (
        create_controllers(confirming)
    )

    # Responder generates a valid proof,
    # but the proof is never delivered.

    bob_controller.respond(
        alice_controller.start()
    )

    assert confirming["bob"].state == (
        SessionState.ACTIVE
    )

    assert confirming["alice"].state == (
        SessionState.CONFIRMING
    )

    with pytest.raises(SessionStateError):

        confirming["alice"].allocate_outgoing()

    alice_controller.abort()

    assert confirming["alice"].state == (
        SessionState.CLOSED
    )

# ==============================
# HS-11
# Forward Secrecy Properties
# ==============================

def test_fresh_ephemeral_keys_per_handshake(
    pending_handshake,
):

    old_context = pending_handshake

    new_context = create_new_handshake(
        old_context
    )

    assert (
        old_context["initiation"]
        .ephemeral_public_key

        !=

        new_context["initiation"]
        .ephemeral_public_key
    )

    old_response, _ = respond(old_context)

    new_response, _ = respond(new_context)

    assert (
        old_response.ephemeral_public_key
        != new_response.ephemeral_public_key
    )


def test_independent_shared_secrets(
    pending_handshake,
):

    old_context = pending_handshake

    new_context = create_new_handshake(
        old_context
    )

    old_response, old_bob_result = (
        respond(old_context)
    )

    new_response, new_bob_result = (
        respond(new_context)
    )

    old_alice_result = (
        old_context["initiator"].finish(
            old_response
        )
    )

    new_alice_result = (
        new_context["initiator"].finish(
            new_response
        )
    )

    assert (
        old_alice_result.shared_secret
        == old_bob_result.shared_secret
    )

    assert (
        new_alice_result.shared_secret
        == new_bob_result.shared_secret
    )

    assert (
        old_alice_result.shared_secret
        != new_alice_result.shared_secret
    )


def test_independent_directional_keys(
    pending_handshake,
):

    old_context = pending_handshake

    new_context = create_new_handshake(
        old_context
    )

    old_response, _ = respond(old_context)

    new_response, _ = respond(new_context)

    old_result = (
        old_context["initiator"].finish(
            old_response
        )
    )

    new_result = (
        new_context["initiator"].finish(
            new_response
        )
    )

    old_keys = establish_session_keys(
        old_context["alice"],
        old_result,
    )

    new_keys = establish_session_keys(
        new_context["alice"],
        new_result,
    )

    old_material = {
        old_keys.send_key,
        old_keys.receive_key,
        old_keys.local_confirmation_key,
        old_keys.peer_confirmation_key,
    }

    new_material = {
        new_keys.send_key,
        new_keys.receive_key,
        new_keys.local_confirmation_key,
        new_keys.peer_confirmation_key,
    }

    assert old_material.isdisjoint(
        new_material
    )


def test_ephemeral_reference_cleared_after_handshake(
    pending_handshake,
):

    context = pending_handshake

    response, _ = respond(context)

    context["initiator"].finish(response)

    assert (
        context["initiator"]
        ._ephemeral_private_key is None
    )

    assert (
        context["initiator"]
        ._signing_private_key is None
    )


def test_confirmation_references_cleared(
    confirming,
):

    alice_controller, bob_controller = (
        create_controllers(confirming)
    )

    response = bob_controller.respond(
        alice_controller.start()
    )

    alice_controller.finish(response)

    for controller in (
        alice_controller,
        bob_controller,
    ):

        assert controller._owner is None

        assert (
            controller._local_confirmation_key
            is None
        )

        assert (
            controller._peer_confirmation_key
            is None
        )