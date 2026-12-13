import uuid

from dataclasses import FrozenInstanceError

import pytest

from client.crypto.key_manager import (
    generate_ed25519_keypair,
)

from client.protocol import (
    SessionManager,
    SessionInfo,

    SessionRole,
    SessionState,

    SessionIdentityError,
    SessionStateError,
    SessionExpiredError,
    SessionNotFoundError,
    SessionLimitError,

    DuplicateSessionError,
    AmbiguousSessionError,
    SessionManagerClosedError,

    InitiatorHandshake,
    respond_to_handshake,

    establish_session_keys,
    KeyConfirmationController,
)


@pytest.fixture
def context():

    alice_private, alice_public = (
        generate_ed25519_keypair()
    )

    bob_private, bob_public = (
        generate_ed25519_keypair()
    )

    alice = SessionManager(

        local_user_id=str(uuid.uuid4()),

        local_device_id=str(uuid.uuid4()),
    )

    bob = SessionManager(

        local_user_id=str(uuid.uuid4()),

        local_device_id=str(uuid.uuid4()),
    )

    yield {
        "alice": alice,
        "bob": bob,

        "alice_private": alice_private,
        "alice_public": alice_public,

        "bob_private": bob_private,
        "bob_public": bob_public,
    }

    alice.close()
    bob.close()

def establish_managed_sessions(context):

    alice_manager = context["alice"]

    bob_manager = context["bob"]

    alice = (
        alice_manager.create_initiator_session(

            peer_user_id=(
                bob_manager.local_user_id
            ),

            peer_device_id=(
                bob_manager.local_device_id
            ),
        )
    )

    bob = (
        bob_manager.create_responder_session(

            session_id=alice.session_id,

            peer_user_id=(
                alice_manager.local_user_id
            ),

            peer_device_id=(
                alice_manager.local_device_id
            ),
        )
    )

    initiator = InitiatorHandshake(

        alice,

        alice_manager.get_handshake_registry(),

        context["alice_private"],

        context["bob_public"],
    )

    initiation = initiator.start()

    response, bob_result = respond_to_handshake(

        initiation,

        bob,

        bob_manager.get_handshake_registry(),

        context["bob_private"],

        context["alice_public"],
    )

    alice_result = initiator.finish(
        response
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

    confirmation = alice_controller.start()

    response = bob_controller.respond(
        confirmation
    )

    alice_controller.finish(response)

    assert alice.state == SessionState.ACTIVE

    assert bob.state == SessionState.ACTIVE

    return alice, bob

def test_create_initiator_session(context):

    alice = context["alice"]
    bob = context["bob"]

    session = alice.create_initiator_session(

        peer_user_id=bob.local_user_id,

        peer_device_id=bob.local_device_id,
    )

    assert session.state == SessionState.PENDING

    assert session.identity.role == (
        SessionRole.INITIATOR
    )

    assert session.identity.local_user_id == (
        alice.local_user_id
    )

    assert session.identity.peer_device_id == (
        bob.local_device_id
    )

    assert uuid.UUID(session.session_id).version == 4

    assert len(
        alice.get_handshake_registry()
    ) == 0

def test_create_responder_session(context):

    alice = context["alice"]
    bob = context["bob"]

    initiation = alice.create_initiator_session(

        peer_user_id=bob.local_user_id,

        peer_device_id=bob.local_device_id,
    )

    response = bob.create_responder_session(

        session_id=initiation.session_id,

        peer_user_id=alice.local_user_id,

        peer_device_id=alice.local_device_id,
    )

    assert response.session_id == (
        initiation.session_id
    )

    assert response.identity.role == (
        SessionRole.RESPONDER
    )

    assert response.state == SessionState.PENDING

    assert len(
        bob.get_handshake_registry()
    ) == 0

def test_unique_initiator_session_ids(context):

    alice = context["alice"]
    bob = context["bob"]

    sessions = [

        alice.create_initiator_session(

            peer_user_id=bob.local_user_id,

            peer_device_id=bob.local_device_id,
        )

        for _ in range(100)
    ]

    assert len({

        session.session_id

        for session in sessions

    }) == 100

def test_self_device_session_rejected(context):

    alice = context["alice"]

    with pytest.raises(SessionIdentityError):

        alice.create_initiator_session(

            peer_user_id=alice.local_user_id,

            peer_device_id=alice.local_device_id,
        )

@pytest.mark.parametrize(
    "session_id",
    [
        None,
        "",
        "invalid",
        str(uuid.uuid1()),
        str(uuid.uuid4()).upper(),
    ],
)

def test_invalid_responder_session_id(
    context,
    session_id,
):

    alice = context["alice"]
    bob = context["bob"]

    with pytest.raises(SessionIdentityError):

        bob.create_responder_session(

            session_id=session_id,

            peer_user_id=alice.local_user_id,

            peer_device_id=alice.local_device_id,
        )

@pytest.mark.parametrize(
    "configuration, expected_error",
    [
        (
            {"lifetime_seconds": 0},
            SessionStateError,
        ),
        (
            {"lifetime_seconds": True},
            SessionStateError,
        ),
        (
            {"max_messages": 0},
            SessionLimitError,
        ),
        (
            {"max_messages": 2**20 + 1},
            SessionLimitError,
        ),
        (
            {"max_messages": True},
            SessionLimitError,
        ),
        (
            {"replay_window_size": 0},
            SessionStateError,
        ),
        (
            {"replay_window_size": 4097},
            SessionStateError,
        ),
        (
            {"replay_window_size": True},
            SessionStateError,
        ),
    ],
)

def test_invalid_manager_configuration(
    configuration,
    expected_error,
):

    with pytest.raises(expected_error):

        SessionManager(

            local_user_id=str(uuid.uuid4()),

            local_device_id=str(uuid.uuid4()),

            **configuration,
        )

@pytest.mark.parametrize(
    "field",
    [
        "local_user_id",
        "local_device_id",
    ],
)

def test_invalid_manager_identity(field):

    arguments = {
        "local_user_id": str(uuid.uuid4()),

        "local_device_id": str(uuid.uuid4()),
    }

    arguments[field] = "invalid"

    with pytest.raises(SessionIdentityError):

        SessionManager(**arguments)

def test_get_active_session(context):

    alice, bob = establish_managed_sessions(
        context
    )

    manager = context["alice"]

    assert manager.get_session(
        alice.session_id
    ) is alice

    assert manager.require_active_session(
        alice.session_id
    ) is alice

    assert manager.find_active_session(

        peer_user_id=bob.identity.local_user_id,

        peer_device_id=bob.identity.local_device_id,

    ) is alice

def test_unknown_session_rejected(context):

    with pytest.raises(SessionNotFoundError):

        context["alice"].get_session(
            str(uuid.uuid4())
        )

def test_no_active_session_for_peer(context):

    alice = context["alice"]
    bob = context["bob"]

    with pytest.raises(SessionNotFoundError):

        alice.find_active_session(

            peer_user_id=bob.local_user_id,

            peer_device_id=bob.local_device_id,
        )

def test_unconfirmed_session_rejected(context):

    alice = context["alice"]
    bob = context["bob"]

    session = alice.create_initiator_session(

        peer_user_id=bob.local_user_id,

        peer_device_id=bob.local_device_id,
    )

    alice.get_handshake_registry().register(
        session
    )

    with pytest.raises(SessionStateError):

        alice.require_active_session(
            session.session_id
        )

def test_ambiguous_active_sessions(context):

    first, _ = establish_managed_sessions(
        context
    )

    second, _ = establish_managed_sessions(
        context
    )

    alice = context["alice"]
    bob = context["bob"]

    assert first.session_id != second.session_id

    with pytest.raises(AmbiguousSessionError):

        alice.find_active_session(

            peer_user_id=bob.local_user_id,

            peer_device_id=bob.local_device_id,
        )

    # Explicit lookup remains valid.

    assert alice.require_active_session(
        first.session_id
    ) is first

    assert alice.require_active_session(
        second.session_id
    ) is second

def test_closed_session_excluded_from_lookup(
    context,
):

    first, _ = establish_managed_sessions(
        context
    )

    second, _ = establish_managed_sessions(
        context
    )

    alice = context["alice"]
    bob = context["bob"]

    alice.close_session(
        first.session_id
    )

    assert alice.find_active_session(

        peer_user_id=bob.local_user_id,

        peer_device_id=bob.local_device_id,

    ) is second

@pytest.mark.parametrize(
    "field",
    [
        "peer_user_id",
        "peer_device_id",
    ],
)
def test_peer_lookup_identity_isolation(
    context,
    field,
):

    establish_managed_sessions(context)

    alice = context["alice"]
    bob = context["bob"]

    arguments = {

        "peer_user_id": bob.local_user_id,

        "peer_device_id": bob.local_device_id,
    }

    arguments[field] = str(uuid.uuid4())

    with pytest.raises(SessionNotFoundError):

        alice.find_active_session(
            **arguments
        )

def test_session_info(context):

    alice, _ = establish_managed_sessions(
        context
    )

    information = (
        context["alice"].get_session_info(
            alice.session_id
        )
    )

    assert type(information) is SessionInfo

    assert information.session_id == (
        alice.session_id
    )

    assert information.state == SessionState.ACTIVE

    assert information.sent_count == 0

    assert information.highest_received_sequence == 0

def test_session_info_is_immutable(context):

    alice, _ = establish_managed_sessions(
        context
    )

    information = (
        context["alice"].get_session_info(
            alice.session_id
        )
    )

    with pytest.raises(FrozenInstanceError):

        information.state = SessionState.CLOSED

def test_session_info_contains_no_keys(context):

    alice, _ = establish_managed_sessions(
        context
    )

    information = (
        context["alice"].get_session_info(
            alice.session_id
        )
    )

    assert set(
        information.__dataclass_fields__
    ) == {

        "session_id",

        "local_user_id",
        "local_device_id",

        "peer_user_id",
        "peer_device_id",

        "role",
        "state",

        "sent_count",

        "highest_received_sequence",
    }

def test_close_managed_session(context):

    alice, _ = establish_managed_sessions(
        context
    )

    manager = context["alice"]

    manager.close_session(
        alice.session_id
    )

    assert alice.state == SessionState.CLOSED

    with pytest.raises(SessionStateError):

        manager.require_active_session(
            alice.session_id
        )

def test_close_sessions_for_peer(context):

    first, _ = establish_managed_sessions(
        context
    )

    second, _ = establish_managed_sessions(
        context
    )

    alice = context["alice"]
    bob = context["bob"]

    closed = alice.close_sessions_for_peer(
        bob.local_device_id
    )

    assert closed == 2

    assert first.state == SessionState.CLOSED

    assert second.state == SessionState.CLOSED

def test_managed_session_expiration(
    context,
    monkeypatch,
):

    clock = [1000.0]

    monkeypatch.setattr(

        "client.protocol.session.time.monotonic",

        lambda: clock[0],
    )

    alice, _ = establish_managed_sessions(
        context
    )

    clock[0] += 3600

    assert alice.state == SessionState.EXPIRED

    with pytest.raises(SessionExpiredError):

        context["alice"].require_active_session(
            alice.session_id
        )

def test_cleanup_inactive_sessions(context):

    first, _ = establish_managed_sessions(
        context
    )

    second, _ = establish_managed_sessions(
        context
    )

    manager = context["alice"]

    manager.close_session(
        first.session_id
    )

    assert manager.cleanup_inactive() == 1

    with pytest.raises(SessionNotFoundError):

        manager.get_session(
            first.session_id
        )

    assert manager.require_active_session(
        second.session_id
    ) is second

def test_session_id_not_reused_after_cleanup(
    context,
):

    alice, bob = establish_managed_sessions(
        context
    )

    manager = context["bob"]

    manager.close_session(
        bob.session_id
    )

    manager.cleanup_inactive()

    duplicate = manager.create_responder_session(

        session_id=bob.session_id,

        peer_user_id=alice.identity.local_user_id,

        peer_device_id=alice.identity.local_device_id,
    )

    with pytest.raises(DuplicateSessionError):

        manager.get_handshake_registry().register(
            duplicate
        )

def test_manager_close_all_sessions(context):

    first, _ = establish_managed_sessions(
        context
    )

    second, _ = establish_managed_sessions(
        context
    )

    manager = context["alice"]

    assert manager.close() == 2

    assert manager.closed

    assert first.state == SessionState.CLOSED

    assert second.state == SessionState.CLOSED

    assert manager.close() == 0

@pytest.mark.parametrize(
    "operation",
    [
        "create_initiator",
        "create_responder",
        "get_session",
        "get_session_info",
        "require_active",
        "find_active",
        "close_session",
        "close_peer",
        "cleanup",
        "get_registry",
    ],
)
def test_closed_manager_rejects_operations(
    context,
    operation,
):

    alice = context["alice"]
    bob = context["bob"]

    session_id = str(uuid.uuid4())

    alice.close()

    operations = {

        "create_initiator": lambda: (
            alice.create_initiator_session(

                peer_user_id=bob.local_user_id,

                peer_device_id=bob.local_device_id,
            )
        ),

        "create_responder": lambda: (
            alice.create_responder_session(

                session_id=session_id,

                peer_user_id=bob.local_user_id,

                peer_device_id=bob.local_device_id,
            )
        ),

        "get_session": lambda: (
            alice.get_session(session_id)
        ),

        "get_session_info": lambda: (
            alice.get_session_info(session_id)
        ),

        "require_active": lambda: (
            alice.require_active_session(session_id)
        ),

        "find_active": lambda: (
            alice.find_active_session(

                peer_user_id=bob.local_user_id,

                peer_device_id=bob.local_device_id,
            )
        ),

        "close_session": lambda: (
            alice.close_session(session_id)
        ),

        "close_peer": lambda: (
            alice.close_sessions_for_peer(
                bob.local_device_id
            )
        ),

        "cleanup": alice.cleanup_inactive,

        "get_registry": alice.get_handshake_registry,
    }

    with pytest.raises(
        SessionManagerClosedError
    ):

        operations[operation]()