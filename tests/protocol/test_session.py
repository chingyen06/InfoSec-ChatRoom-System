import uuid

from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor

import pytest

from client.protocol import (
    AuthenticatedHeader,

    SessionRole,
    SessionState,
    SessionIdentity,
    SecureSession,
    SessionRegistry,

    SessionStateError,
    SessionExpiredError,
    SessionIdentityError,
    SessionKeyError,
    SessionLimitError,
    SessionNotFoundError,
    DuplicateSessionError,
    ReplayRejectedError,
)


SEND_KEY = b"a" * 32

RECEIVE_KEY = b"b" * 32

def activate_test_session(session):
    """
    Test-only simulation of verified key confirmation.

    Used exclusively for isolated session state tests.
    """

    owner = session._claim_confirmation(
        send_key=SEND_KEY,
        receive_key=RECEIVE_KEY,
    )

    session.mark_key_confirmation_complete(
        owner=owner
    )

@pytest.fixture
def identity():

    return SessionIdentity.create_initiator(
        local_user_id=str(uuid.uuid4()),
        local_device_id=str(uuid.uuid4()),

        peer_user_id=str(uuid.uuid4()),
        peer_device_id=str(uuid.uuid4()),
    )


@pytest.fixture
def session(identity):

    return SecureSession(identity)


@pytest.fixture
def active_session(session):

    session.begin_negotiation()

    session.install_keys(
        send_key=SEND_KEY,
        receive_key=RECEIVE_KEY,
    )

    activate_test_session(session)

    return session


@pytest.fixture
def registry(identity):

    return SessionRegistry(
        local_user_id=identity.local_user_id,
        local_device_id=identity.local_device_id,
    )


def incoming_header(
    identity,
    sequence=1,
):

    return AuthenticatedHeader(
        session_id=identity.session_id,

        sender_id=identity.peer_user_id,
        sender_device_id=identity.peer_device_id,

        recipient_id=identity.local_user_id,
        recipient_device_id=identity.local_device_id,

        sequence=sequence,
    )

# ==============================
# Session Identity Tests
# ==============================

def test_valid_session_identity(identity):

    assert uuid.UUID(
        identity.session_id
    ).version == 4

    assert (
        identity.role
        == SessionRole.INITIATOR
    )


def test_unique_session_identifiers(identity):

    another = (
        SessionIdentity.create_initiator(
            local_user_id=identity.local_user_id,
            local_device_id=identity.local_device_id,
            peer_user_id=identity.peer_user_id,
            peer_device_id=identity.peer_device_id,
        )
    )

    assert (
        identity.session_id
        != another.session_id
    )


@pytest.mark.parametrize(
    "field",
    [
        "session_id",
        "local_user_id",
        "local_device_id",
        "peer_user_id",
        "peer_device_id",
    ],
)
def test_invalid_session_identity(
    identity,
    field,
):

    with pytest.raises(SessionIdentityError):

        replace(
            identity,
            **{field: "invalid-uuid"},
        )


def test_invalid_session_role(identity):

    with pytest.raises(SessionIdentityError):

        replace(
            identity,
            role="initiator",
        )


def test_same_device_rejected(identity):

    with pytest.raises(SessionIdentityError):

        replace(
            identity,
            peer_device_id=(
                identity.local_device_id
            ),
        )


def test_same_account_different_devices_allowed(
    identity,
):

    updated = replace(
        identity,

        peer_user_id=identity.local_user_id,
    )

    assert (
        updated.local_user_id
        == updated.peer_user_id
    )

    assert (
        updated.local_device_id
        != updated.peer_device_id
    )


def test_outgoing_header(identity):

    header = identity.outgoing_header(1)

    assert (
        header.session_id
        == identity.session_id
    )

    assert (
        header.sender_device_id
        == identity.local_device_id
    )

    assert (
        header.recipient_device_id
        == identity.peer_device_id
    )

    assert header.sequence == 1


def test_valid_incoming_header(identity):

    header = incoming_header(identity)

    identity.validate_incoming_header(
        header
    )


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
def test_incoming_identity_mismatch(
    identity,
    field,
):

    header = incoming_header(identity)

    modified = replace(
        header,

        **{field: str(uuid.uuid4())},
    )

    with pytest.raises(SessionIdentityError):

        identity.validate_incoming_header(
            modified
        )
# ==============================
# Session State Tests
# ==============================

def test_initial_state(session):

    assert session.state == (
        SessionState.PENDING
    )


def test_valid_state_transitions(session):

    session.begin_negotiation()

    assert session.state == (
        SessionState.NEGOTIATING
    )

    session.install_keys(
        send_key=SEND_KEY,
        receive_key=RECEIVE_KEY,
    )

    assert session.state == (
        SessionState.CONFIRMING
    )

    activate_test_session(session)

    assert session.state == (
        SessionState.ACTIVE
    )

    session.close()

    assert session.state == (
        SessionState.CLOSED
    )


def test_cannot_activate_pending_session(session):

    with pytest.raises(SessionStateError):

        activate_test_session(session)


def test_cannot_install_keys_before_negotiation(
    session,
):

    with pytest.raises(SessionStateError):

        session.install_keys(
            send_key=SEND_KEY,
            receive_key=RECEIVE_KEY,
        )


def test_cannot_repeat_negotiation(session):

    session.begin_negotiation()

    with pytest.raises(SessionStateError):

        session.begin_negotiation()


def test_cannot_activate_negotiating_session(
    session,
):

    session.begin_negotiation()

    with pytest.raises(SessionStateError):

        session.mark_key_confirmation_complete()


def test_cannot_send_before_active(session):

    with pytest.raises(SessionStateError):

        session.allocate_outgoing()


def test_cannot_receive_before_active(
    session,
    identity,
):

    with pytest.raises(SessionStateError):

        session.prepare_incoming(
            incoming_header(identity)
        )


def test_confirming_session_cannot_send(session):

    session.begin_negotiation()

    session.install_keys(
        send_key=SEND_KEY,
        receive_key=RECEIVE_KEY,
    )

    with pytest.raises(SessionStateError):

        session.allocate_outgoing()


def test_closed_session_cannot_reactivate(
    active_session,
):

    active_session.close()

    with pytest.raises(SessionStateError):

        active_session.mark_key_confirmation_complete()


def test_close_is_idempotent(active_session):

    active_session.close()

    active_session.close()

    assert active_session.state == (
        SessionState.CLOSED
    )


def test_closed_session_cannot_send(
    active_session,
):

    active_session.close()

    with pytest.raises(SessionStateError):

        active_session.allocate_outgoing()


def test_closed_session_cannot_receive(
    active_session,
    identity,
):

    active_session.close()

    with pytest.raises(SessionStateError):

        active_session.prepare_incoming(
            incoming_header(identity)
        )

# ==============================
# Session Key Tests
# ==============================

@pytest.mark.parametrize(
    "key",
    [
        b"",
        b"x" * 31,
        b"x" * 33,
        "invalid",
        bytearray(b"x" * 32),
    ],
)
def test_invalid_directional_key_rejected(
    session,
    key,
):

    session.begin_negotiation()

    with pytest.raises(SessionKeyError):

        session.install_keys(
            send_key=key,
            receive_key=RECEIVE_KEY,
        )

    assert session.state == (
        SessionState.NEGOTIATING
    )


def test_identical_directional_keys_rejected(
    session,
):

    session.begin_negotiation()

    with pytest.raises(SessionKeyError):

        session.install_keys(
            send_key=SEND_KEY,
            receive_key=SEND_KEY,
        )


def test_directional_key_selection(
    active_session,
    identity,
):

    _, send_key = (
        active_session.allocate_outgoing()
    )

    receive_key = (
        active_session.prepare_incoming(
            incoming_header(identity)
        )
    )

    assert send_key == SEND_KEY

    assert receive_key == RECEIVE_KEY

    assert send_key != receive_key


def test_cannot_replace_active_session_keys(
    active_session,
):

    with pytest.raises(SessionStateError):

        active_session.install_keys(
            send_key=b"c" * 32,
            receive_key=b"d" * 32,
        )


def test_close_clears_internal_key_references(
    active_session,
):

    active_session.close()

    assert active_session._send_key is None

    assert active_session._receive_key is None

# ==============================
# Sequence Tests
# ==============================

def test_outgoing_sequence_increments(
    active_session,
):

    for expected in (1, 2, 3):

        header, _ = (
            active_session.allocate_outgoing()
        )

        assert header.sequence == expected

    assert active_session.sent_count == 3


def test_session_message_limit(identity):

    session = SecureSession(
        identity,
        max_messages=2,
    )

    session.begin_negotiation()

    session.install_keys(
        send_key=SEND_KEY,
        receive_key=RECEIVE_KEY,
    )

    activate_test_session(session)

    session.allocate_outgoing()

    session.allocate_outgoing()

    with pytest.raises(SessionLimitError):

        session.allocate_outgoing()

    assert session.sent_count == 2


def test_concurrent_outgoing_sequences(
    active_session,
):

    def allocate(_):

        header, _ = (
            active_session.allocate_outgoing()
        )

        return header.sequence

    with ThreadPoolExecutor(
        max_workers=8
    ) as executor:

        sequences = list(
            executor.map(
                allocate,
                range(100),
            )
        )

    assert sorted(sequences) == list(
        range(1, 101)
    )


# ==============================
# Replay Tests
# ==============================

def test_prepare_does_not_update_replay(
    active_session,
    identity,
):

    header = incoming_header(identity)

    active_session.prepare_incoming(
        header
    )

    assert (
        active_session.highest_received_sequence
        == 0
    )


def test_commit_updates_replay(
    active_session,
    identity,
):

    header = incoming_header(identity)

    active_session.prepare_incoming(
        header
    )

    # Simulate successful signature and
    # AEAD verification.

    active_session.commit_incoming(
        header
    )

    assert (
        active_session.highest_received_sequence
        == 1
    )


def test_duplicate_sequence_rejected(
    active_session,
    identity,
):

    header = incoming_header(identity)

    active_session.prepare_incoming(
        header
    )

    active_session.commit_incoming(
        header
    )

    with pytest.raises(ReplayRejectedError):

        active_session.prepare_incoming(
            header
        )


def test_duplicate_commit_rejected(
    active_session,
    identity,
):

    header = incoming_header(identity)

    active_session.prepare_incoming(
        header
    )

    active_session.commit_incoming(
        header
    )

    with pytest.raises(ReplayRejectedError):

        active_session.commit_incoming(
            header
        )


def test_concurrent_replay_commit(
    active_session,
    identity,
):

    header = incoming_header(identity)

    # Simulate two callers completing
    # pre-check before either commits.

    active_session.prepare_incoming(
        header
    )

    active_session.prepare_incoming(
        header
    )

    def commit(_):

        try:
            active_session.commit_incoming(
                header
            )

            return True

        except ReplayRejectedError:

            return False

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        results = list(
            executor.map(
                commit,
                range(2),
            )
        )

    assert results.count(True) == 1

    assert results.count(False) == 1


def test_out_of_order_messages_accepted(
    active_session,
    identity,
):

    for sequence in (3, 1, 2):

        header = incoming_header(
            identity,
            sequence,
        )

        active_session.prepare_incoming(
            header
        )

        active_session.commit_incoming(
            header
        )

    assert (
        active_session.highest_received_sequence
        == 3
    )


def test_old_message_outside_window_rejected(
    active_session,
    identity,
):

    latest = incoming_header(
        identity,
        100,
    )

    active_session.prepare_incoming(
        latest
    )

    active_session.commit_incoming(
        latest
    )

    old = incoming_header(
        identity,
        36,
    )

    with pytest.raises(ReplayRejectedError):

        active_session.prepare_incoming(
            old
        )


def test_cross_session_message_rejected(
    active_session,
    identity,
):

    header = incoming_header(identity)

    modified = replace(
        header,
        session_id=str(uuid.uuid4()),
    )

    with pytest.raises(SessionIdentityError):

        active_session.prepare_incoming(
            modified
        )

    assert (
        active_session.highest_received_sequence
        == 0
    )


def test_receive_sequence_limit(identity):

    session = SecureSession(
        identity,
        max_messages=2,
    )

    session.begin_negotiation()

    session.install_keys(
        send_key=SEND_KEY,
        receive_key=RECEIVE_KEY,
    )

    activate_test_session(session)

    header = incoming_header(
        identity,
        3,
    )

    with pytest.raises(SessionLimitError):

        session.prepare_incoming(
            header
        )

# ==============================
# Expiration Tests
# ==============================

def test_session_expiration(
    identity,
    monkeypatch,
):

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",
        lambda: 1000.0,
    )

    session = SecureSession(
        identity,
        lifetime_seconds=60,
    )

    session.begin_negotiation()

    session.install_keys(
        send_key=SEND_KEY,
        receive_key=RECEIVE_KEY,
    )

    activate_test_session(session)

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",
        lambda: 1060.0,
    )

    assert session.state == (
        SessionState.EXPIRED
    )

    with pytest.raises(SessionExpiredError):

        session.allocate_outgoing()

    assert session._send_key is None

    assert session._receive_key is None


def test_expiration_during_verification(
    identity,
    monkeypatch,
):

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",
        lambda: 1000.0,
    )

    session = SecureSession(
        identity,
        lifetime_seconds=60,
    )

    session.begin_negotiation()

    session.install_keys(
        send_key=SEND_KEY,
        receive_key=RECEIVE_KEY,
    )

    activate_test_session(session)

    header = incoming_header(identity)

    session.prepare_incoming(
        header
    )

    monkeypatch.setattr(
        "client.protocol.session.time.monotonic",
        lambda: 1061.0,
    )

    with pytest.raises(SessionExpiredError):

        session.commit_incoming(
            header
        )

    assert (
        session.highest_received_sequence
        == 0
    )


def test_close_during_verification(
    active_session,
    identity,
):

    header = incoming_header(identity)

    active_session.prepare_incoming(
        header
    )

    active_session.close()

    with pytest.raises(SessionStateError):

        active_session.commit_incoming(
            header
        )

    assert (
        active_session.highest_received_sequence
        == 0
    )


def test_invalid_session_lifetime(identity):

    with pytest.raises(SessionStateError):

        SecureSession(
            identity,
            lifetime_seconds=0,
        )

# ==============================
# Session Registry Tests
# ==============================

def test_register_and_get_session(
    registry,
    session,
):

    registry.register(session)

    assert len(registry) == 1

    assert registry.get(
        session.session_id
    ) is session


def test_duplicate_session_rejected(
    registry,
    session,
):

    registry.register(session)

    with pytest.raises(DuplicateSessionError):

        registry.register(session)


def test_registry_capacity_preserves_live_sessions_and_used_ids(registry, identity, monkeypatch):
    monkeypatch.setattr(SessionRegistry, "MAX_SESSIONS", 1)
    monkeypatch.setattr(SessionRegistry, "MAX_USED_IDS", 2)
    first = SecureSession(identity)
    registry.register(first)

    def fresh():
        return SecureSession(replace(identity, session_id=str(uuid.uuid4())))

    second = fresh()
    with pytest.raises(SessionLimitError):
        registry.register(second)
    assert registry.get(first.session_id) is first
    first.close()
    registry.register(second)
    second.close()
    registry.cleanup_inactive()
    with pytest.raises(DuplicateSessionError):
        registry.register(SecureSession(identity))
    with pytest.raises(SessionLimitError):
        registry.register(fresh())


def test_unknown_session_rejected(registry):

    with pytest.raises(SessionNotFoundError):

        registry.get(
            str(uuid.uuid4())
        )


def test_foreign_local_context_rejected(
    registry,
    identity,
):

    foreign_identity = replace(
        identity,

        local_user_id=str(uuid.uuid4()),
    )

    foreign_session = SecureSession(
        foreign_identity
    )

    with pytest.raises(SessionIdentityError):

        registry.register(
            foreign_session
        )


def test_close_registered_session(
    registry,
    session,
):

    registry.register(session)

    registry.close_session(
        session.session_id
    )

    assert session.state == (
        SessionState.CLOSED
    )


def test_cleanup_inactive_sessions(
    registry,
    session,
):

    registry.register(session)

    session.close()

    assert registry.cleanup_inactive() == 1

    assert len(registry) == 0

    with pytest.raises(SessionNotFoundError):

        registry.get(
            session.session_id
        )


def test_session_id_cannot_be_reused(
    registry,
    session,
    identity,
):

    registry.register(session)

    session.close()

    registry.cleanup_inactive()

    replacement = SecureSession(identity)

    with pytest.raises(DuplicateSessionError):

        registry.register(replacement)


def test_close_sessions_for_peer(
    registry,
    session,
    identity,
):

    registry.register(session)

    same_peer = SecureSession(
        replace(
            identity,

            session_id=str(uuid.uuid4()),
        )
    )

    other_peer = SecureSession(
        replace(
            identity,

            session_id=str(uuid.uuid4()),

            peer_device_id=str(uuid.uuid4()),
        )
    )

    registry.register(same_peer)

    registry.register(other_peer)

    closed = registry.close_sessions_for_peer(
        identity.peer_device_id
    )

    assert closed == 2

    assert session.state == (
        SessionState.CLOSED
    )

    assert same_peer.state == (
        SessionState.CLOSED
    )

    assert other_peer.state == (
        SessionState.PENDING
    )


def test_independent_session_sequences(
    registry,
    session,
    identity,
):

    another = SecureSession(
        replace(
            identity,

            session_id=str(uuid.uuid4()),
        )
    )

    for item in (session, another):

        registry.register(item)

        item.begin_negotiation()

        item.install_keys(
            send_key=SEND_KEY,
            receive_key=RECEIVE_KEY,
        )

        activate_test_session(item)

    header_a, _ = (
        session.allocate_outgoing()
    )

    header_b, _ = (
        another.allocate_outgoing()
    )

    assert header_a.sequence == 1

    assert header_b.sequence == 1

    assert (
        header_a.session_id
        != header_b.session_id
    )
