import uuid
import hashlib
import hmac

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

    HandshakeResult,
    HandshakeMessage,
    InitiatorHandshake,
    respond_to_handshake,

    DirectionalSessionKeys,
    derive_directional_session_keys,
    install_directional_session_keys,
    establish_session_keys,

    KeyDerivationError,
    SessionIdentityError,
    SessionStateError,
)


SHARED_SECRET = bytes(range(32))

TRANSCRIPT_HASH = hashlib.sha256(
    b"Directional key derivation test"
).digest()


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
def results(identities):

    alice, bob = identities

    return (
        HandshakeResult(
            identity=alice,

            shared_secret=SHARED_SECRET,

            transcript_hash=TRANSCRIPT_HASH,
        ),

        HandshakeResult(
            identity=bob,

            shared_secret=SHARED_SECRET,

            transcript_hash=TRANSCRIPT_HASH,
        ),
    )


@pytest.fixture
def alice_result(results):

    return results[0]


@pytest.fixture
def bob_result(results):

    return results[1]


@pytest.fixture
def alice_keys(alice_result):

    return derive_directional_session_keys(
        alice_result
    )


@pytest.fixture
def bob_keys(bob_result):

    return derive_directional_session_keys(
        bob_result
    )


@pytest.fixture
def negotiating_session(alice_result):

    session = SecureSession(
        alice_result.identity
    )

    session.begin_negotiation()

    return session


def all_keys(keys):

    return (
        keys.send_key,

        keys.receive_key,

        keys.local_confirmation_key,

        keys.peer_confirmation_key,
    )

# ==============================
# Key Derivation Tests
# ==============================

def test_derived_key_lengths(alice_keys):

    for key in all_keys(alice_keys):

        assert type(key) is bytes

        assert len(key) == 32


def test_all_keys_are_distinct(alice_keys):

    keys = all_keys(alice_keys)

    assert len(set(keys)) == 4


def test_deterministic_key_derivation(
    alice_result,
):

    first = derive_directional_session_keys(
        alice_result
    )

    second = derive_directional_session_keys(
        alice_result
    )

    assert first == second


def test_shared_secret_not_used_directly(
    alice_result,
    alice_keys,
):

    for key in all_keys(alice_keys):

        assert key != alice_result.shared_secret


def test_confirmation_keys_are_separate(
    alice_keys,
):

    encryption_keys = {
        alice_keys.send_key,

        alice_keys.receive_key,
    }

    confirmation_keys = {
        alice_keys.local_confirmation_key,

        alice_keys.peer_confirmation_key,
    }

    assert encryption_keys.isdisjoint(
        confirmation_keys
    )


@pytest.mark.parametrize(
    "invalid_result",
    [
        None,
        {},
        b"invalid",
        "invalid",
    ],
)
def test_invalid_handshake_result_rejected(
    invalid_result,
):

    with pytest.raises(KeyDerivationError):

        derive_directional_session_keys(
            invalid_result
        )


def test_session_identity_preserved(
    alice_result,
    alice_keys,
):

    assert (
        alice_keys.identity
        == alice_result.identity
    )


def test_transcript_hash_preserved(
    alice_result,
    alice_keys,
):

    assert (
        alice_keys.transcript_hash
        == alice_result.transcript_hash
    )

# ==============================
# Independent HKDF Reference
# ==============================

def reference_hkdf(
    shared_secret,
    salt,
    info,
):
    """
    Test-only HKDF-SHA256 reference.

    This reference supports exactly one
    32-byte output block.
    """

    prk = hmac.new(
        salt,

        shared_secret,

        hashlib.sha256,
    ).digest()

    return hmac.new(
        prk,

        info + b"\x01",

        hashlib.sha256,
    ).digest()


@pytest.mark.parametrize(
    "field, info",
    [
        (
            "send_key",

            b"InfoSec-ChatRoom/v2/kdf/"
            b"initiator-to-responder/encryption\x00",
        ),

        (
            "receive_key",

            b"InfoSec-ChatRoom/v2/kdf/"
            b"responder-to-initiator/encryption\x00",
        ),

        (
            "local_confirmation_key",

            b"InfoSec-ChatRoom/v2/kdf/"
            b"initiator/confirmation\x00",
        ),

        (
            "peer_confirmation_key",

            b"InfoSec-ChatRoom/v2/kdf/"
            b"responder/confirmation\x00",
        ),
    ],
)
def test_hkdf_reference(
    alice_result,
    alice_keys,
    field,
    info,
):

    expected = reference_hkdf(
        alice_result.shared_secret,

        alice_result.transcript_hash,

        info,
    )

    actual = getattr(
        alice_keys,
        field,
    )

    assert actual == expected

# ==============================
# Direction Mapping Tests
# ==============================

def test_initiator_send_matches_responder_receive(
    alice_keys,
    bob_keys,
):

    assert (
        alice_keys.send_key
        == bob_keys.receive_key
    )


def test_responder_send_matches_initiator_receive(
    alice_keys,
    bob_keys,
):

    assert (
        bob_keys.send_key
        == alice_keys.receive_key
    )


def test_initiator_confirmation_mapping(
    alice_keys,
    bob_keys,
):

    assert (
        alice_keys.local_confirmation_key

        == bob_keys.peer_confirmation_key
    )


def test_responder_confirmation_mapping(
    alice_keys,
    bob_keys,
):

    assert (
        bob_keys.local_confirmation_key

        == alice_keys.peer_confirmation_key
    )


def test_role_preserved(
    alice_keys,
    bob_keys,
):

    assert alice_keys.role == (
        SessionRole.INITIATOR
    )

    assert bob_keys.role == (
        SessionRole.RESPONDER
    )


# ==============================
# Context Binding Tests
# ==============================

def test_different_transcript_changes_keys(
    alice_result,
    alice_keys,
):

    modified = replace(
        alice_result,

        transcript_hash=hashlib.sha256(
            b"Different transcript"
        ).digest(),
    )

    modified_keys = (
        derive_directional_session_keys(
            modified
        )
    )

    for original, changed in zip(
        all_keys(alice_keys),

        all_keys(modified_keys),
    ):

        assert original != changed


def test_different_shared_secret_changes_keys(
    alice_result,
    alice_keys,
):

    modified = replace(
        alice_result,

        shared_secret=b"z" * 32,
    )

    modified_keys = (
        derive_directional_session_keys(
            modified
        )
    )

    for original, changed in zip(
        all_keys(alice_keys),

        all_keys(modified_keys),
    ):

        assert original != changed


@pytest.mark.parametrize(
    "field",
    [
        "send_key",
        "receive_key",
        "local_confirmation_key",
        "peer_confirmation_key",
    ],
)
def test_invalid_key_length_rejected(
    alice_keys,
    field,
):

    with pytest.raises(KeyDerivationError):

        replace(
            alice_keys,

            **{field: b"x" * 31},
        )


def test_duplicate_key_material_rejected(
    alice_keys,
):

    with pytest.raises(KeyDerivationError):

        replace(
            alice_keys,

            local_confirmation_key=(
                alice_keys.send_key
            ),
        )


def test_invalid_transcript_hash_rejected(
    alice_keys,
):

    with pytest.raises(KeyDerivationError):

        replace(
            alice_keys,

            transcript_hash=b"x" * 31,
        )

# ==============================
# Session Installation Tests
# ==============================

def test_install_keys_transitions_to_confirming(
    negotiating_session,
    alice_keys,
):

    install_directional_session_keys(
        negotiating_session,
        alice_keys,
    )

    assert negotiating_session.state == (
        SessionState.CONFIRMING
    )


def test_establish_session_keys(
    negotiating_session,
    alice_result,
):

    keys = establish_session_keys(
        negotiating_session,
        alice_result,
    )

    assert isinstance(
        keys,
        DirectionalSessionKeys,
    )

    assert negotiating_session.state == (
        SessionState.CONFIRMING
    )


def test_installed_encryption_keys(
    negotiating_session,
    alice_keys,
):

    install_directional_session_keys(
        negotiating_session,
        alice_keys,
    )

    assert (
        negotiating_session._send_key
        == alice_keys.send_key
    )

    assert (
        negotiating_session._receive_key
        == alice_keys.receive_key
    )


def test_pending_session_rejects_installation(
    alice_result,
    alice_keys,
):

    session = SecureSession(
        alice_result.identity
    )

    with pytest.raises(SessionStateError):

        install_directional_session_keys(
            session,
            alice_keys,
        )

    assert session.state == (
        SessionState.PENDING
    )


def test_closed_session_rejects_installation(
    negotiating_session,
    alice_keys,
):

    negotiating_session.close()

    with pytest.raises(SessionStateError):

        install_directional_session_keys(
            negotiating_session,
            alice_keys,
        )


def test_repeated_key_installation_rejected(
    negotiating_session,
    alice_keys,
):

    install_directional_session_keys(
        negotiating_session,
        alice_keys,
    )

    with pytest.raises(SessionStateError):

        install_directional_session_keys(
            negotiating_session,
            alice_keys,
        )


def test_foreign_session_keys_rejected(
    negotiating_session,
    alice_keys,
):

    foreign_identity = replace(
        alice_keys.identity,

        session_id=str(uuid.uuid4()),
    )

    foreign_keys = replace(
        alice_keys,

        identity=foreign_identity,
    )

    with pytest.raises(SessionIdentityError):

        install_directional_session_keys(
            negotiating_session,
            foreign_keys,
        )

    assert negotiating_session.state == (
        SessionState.NEGOTIATING
    )


def test_wrong_device_context_rejected(
    negotiating_session,
    alice_keys,
):

    foreign_identity = replace(
        alice_keys.identity,

        peer_device_id=str(uuid.uuid4()),
    )

    foreign_keys = replace(
        alice_keys,

        identity=foreign_identity,
    )

    with pytest.raises(SessionIdentityError):

        install_directional_session_keys(
            negotiating_session,
            foreign_keys,
        )


def test_wrong_role_context_rejected(
    negotiating_session,
    alice_keys,
):

    foreign_identity = replace(
        alice_keys.identity,

        role=SessionRole.RESPONDER,
    )

    foreign_keys = replace(
        alice_keys,

        identity=foreign_identity,
    )

    with pytest.raises(SessionIdentityError):

        install_directional_session_keys(
            negotiating_session,
            foreign_keys,
        )


def test_mismatched_handshake_result_rejected(
    negotiating_session,
    bob_result,
):

    with pytest.raises(SessionIdentityError):

        establish_session_keys(
            negotiating_session,
            bob_result,
        )


def test_confirming_session_cannot_send(
    negotiating_session,
    alice_result,
):

    establish_session_keys(
        negotiating_session,
        alice_result,
    )

    with pytest.raises(SessionStateError):

        negotiating_session.allocate_outgoing()


def test_confirming_session_cannot_receive(
    negotiating_session,
    alice_result,
    bob_result,
):

    establish_session_keys(
        negotiating_session,
        alice_result,
    )

    incoming = (
        bob_result.identity.outgoing_header(1)
    )

    with pytest.raises(SessionStateError):

        negotiating_session.prepare_incoming(
            incoming
        )

    assert (
        negotiating_session.highest_received_sequence
        == 0
    )


def test_installation_rejects_expired_session(
    alice_result,
    alice_keys,
    monkeypatch,
):

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",

        lambda: 1000.0,
    )

    session = SecureSession(
        alice_result.identity,

        lifetime_seconds=60,
    )

    session.begin_negotiation()

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",

        lambda: 1060.0,
    )

    with pytest.raises(SessionStateError):

        install_directional_session_keys(
            session,
            alice_keys,
        )

    assert session.state == (
        SessionState.EXPIRED
    )

# ==============================
# Full Handshake Integration
# ==============================

def perform_handshake(
    alice_identity,
    bob_identity,
    alice_signing_keys,
    bob_signing_keys,
):

    alice_private, alice_public = (
        alice_signing_keys
    )

    bob_private, bob_public = (
        bob_signing_keys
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

    return (
        alice_session,
        bob_session,
        alice_result,
        bob_result,
    )


def test_full_handshake_key_derivation(
    identities,
):

    alice_identity, bob_identity = identities

    (
        alice_session,
        bob_session,
        alice_result,
        bob_result,
    ) = perform_handshake(
        alice_identity,

        bob_identity,

        generate_ed25519_keypair(),

        generate_ed25519_keypair(),
    )

    alice_keys = establish_session_keys(
        alice_session,
        alice_result,
    )

    bob_keys = establish_session_keys(
        bob_session,
        bob_result,
    )

    assert (
        alice_result.shared_secret
        == bob_result.shared_secret
    )

    assert (
        alice_keys.transcript_hash
        == bob_keys.transcript_hash
    )

    assert (
        alice_keys.send_key
        == bob_keys.receive_key
    )

    assert (
        alice_keys.receive_key
        == bob_keys.send_key
    )

    assert (
        alice_keys.local_confirmation_key
        == bob_keys.peer_confirmation_key
    )

    assert (
        alice_keys.peer_confirmation_key
        == bob_keys.local_confirmation_key
    )

    assert alice_session.state == (
        SessionState.CONFIRMING
    )

    assert bob_session.state == (
        SessionState.CONFIRMING
    )


def test_new_handshake_produces_new_keys(
    identities,
):

    alice_identity, bob_identity = identities

    alice_signing_keys = (
        generate_ed25519_keypair()
    )

    bob_signing_keys = (
        generate_ed25519_keypair()
    )

    first = perform_handshake(
        alice_identity,

        bob_identity,

        alice_signing_keys,

        bob_signing_keys,
    )

    new_session_id = str(uuid.uuid4())

    new_alice_identity = replace(
        alice_identity,

        session_id=new_session_id,
    )

    new_bob_identity = replace(
        bob_identity,

        session_id=new_session_id,
    )

    second = perform_handshake(
        new_alice_identity,

        new_bob_identity,

        alice_signing_keys,

        bob_signing_keys,
    )

    first_keys = establish_session_keys(
        first[0],
        first[2],
    )

    second_keys = establish_session_keys(
        second[0],
        second[2],
    )

    assert (
        first_keys.session_id
        != second_keys.session_id
    )

    assert (
        first_keys.transcript_hash
        != second_keys.transcript_hash
    )

    for original, changed in zip(
        all_keys(first_keys),

        all_keys(second_keys),
    ):

        assert original != changed

