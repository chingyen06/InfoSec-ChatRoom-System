import json
import uuid

from copy import deepcopy
from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from client.crypto.key_manager import (
    generate_ed25519_keypair,
)

from client.protocol import (
    SessionManager,
    SessionState,

    HandshakeOrchestrator,
    HandshakeAction,

    SessionManagerClosedError,
    SessionNotFoundError,

    HandshakeStateError,
    HandshakeAuthenticationError,
    ConfirmationAuthenticationError,

    DuplicateSessionError,
    InvalidSigningKeyError,
    InvalidVerificationKeyError,

    ProtocolError,

    encrypt_secure_message,
    decrypt_secure_message,
)

from client.protocol import handshake_orchestrator


@pytest.fixture
def context():

    alice_private, alice_public = (
        generate_ed25519_keypair()
    )

    bob_private, bob_public = (
        generate_ed25519_keypair()
    )

    alice_manager = SessionManager(

        local_user_id=str(uuid.uuid4()),

        local_device_id=str(uuid.uuid4()),
    )

    bob_manager = SessionManager(

        local_user_id=str(uuid.uuid4()),

        local_device_id=str(uuid.uuid4()),
    )

    alice = HandshakeOrchestrator(

        session_manager=alice_manager,

        signing_private_key=alice_private,
    )

    bob = HandshakeOrchestrator(

        session_manager=bob_manager,

        signing_private_key=bob_private,
    )

    try:

        yield {
            "alice": alice,
            "bob": bob,

            "alice_manager": alice_manager,
            "bob_manager": bob_manager,

            "alice_private": alice_private,
            "alice_public": alice_public,

            "bob_private": bob_private,
            "bob_public": bob_public,
        }

    finally:

        alice.close()
        bob.close()

def relay(frame, sender_manager):

    incoming = deepcopy(frame)

    incoming["data"].update({

        "sender_id": (
            sender_manager.local_user_id
        ),

        "sender_device_id": (
            sender_manager.local_device_id
        ),
    })

    return json.dumps(incoming)

def start(context):

    bob = context["bob_manager"]

    return context["alice"].start_handshake(

        peer_user_id=bob.local_user_id,

        peer_device_id=bob.local_device_id,

        trusted_peer_signing_key=(
            context["bob_public"]
        ),
    )


def respond(context, initiation):

    alice = context["alice_manager"]

    return context["bob"].handle_handshake_init(

        raw_frame=relay(
            initiation.outgoing_frame,
            alice,
        ),

        session_id=(
            initiation.session.session_id
        ),

        peer_user_id=alice.local_user_id,

        peer_device_id=alice.local_device_id,

        trusted_peer_signing_key=(
            context["alice_public"]
        ),
    )


def initiate_confirmation(context):

    initiation = start(context)

    response = respond(
        context,
        initiation,
    )

    proof = (
        context["alice"].handle_handshake_response(

            session_id=(
                initiation.session.session_id
            ),

            raw_frame=relay(

                response.outgoing_frame,

                context["bob_manager"],
            ),
        )
    )

    return proof


def complete(context):

    proof = initiate_confirmation(
        context
    )

    session_id = proof.session.session_id

    final_proof = (
        context["bob"].handle_confirmation(

            session_id=session_id,

            raw_frame=relay(

                proof.outgoing_frame,

                context["alice_manager"],
            ),
        )
    )

    completed = (
        context["alice"].handle_confirmation(

            session_id=session_id,

            raw_frame=relay(

                final_proof.outgoing_frame,

                context["bob_manager"],
            ),
        )
    )

    return completed, final_proof

def test_start_handshake(context):

    action = start(context)

    assert type(action) is HandshakeAction

    assert action.session.state == (
        SessionState.NEGOTIATING
    )

    assert (
        action.outgoing_frame["data"]
        ["payload"]["type"] == "init"
    )

    assert context["alice"].pending_count == 1


def test_handle_handshake_init(context):

    initiation = start(context)

    response = respond(
        context,
        initiation,
    )

    assert response.session.state == (
        SessionState.CONFIRMING
    )

    assert (
        response.outgoing_frame["data"]
        ["payload"]["type"] == "response"
    )

    assert context["bob"].pending_count == 1


def test_handle_handshake_response(context):

    proof = initiate_confirmation(
        context
    )

    assert proof.session.state == (
        SessionState.CONFIRMING
    )

    assert (
        proof.outgoing_frame["data"]
        ["payload"]["type"] == "confirmation"
    )


def test_complete_orchestrated_handshake(context):

    alice, bob = complete(context)

    assert alice.session.state == (
        SessionState.ACTIVE
    )

    assert bob.session.state == (
        SessionState.ACTIVE
    )

    assert (
        alice.session.session_id
        == bob.session.session_id
    )

    assert alice.outgoing_frame is None

    assert bob.outgoing_frame is not None

    assert context["alice"].pending_count == 0

    assert context["bob"].pending_count == 0

def test_orchestrated_secure_messaging(context):

    completed, _ = complete(context)

    session_id = completed.session.session_id

    alice = (
        context["alice_manager"]
        .require_active_session(session_id)
    )

    bob = (
        context["bob_manager"]
        .require_active_session(session_id)
    )

    envelope = encrypt_secure_message(

        session=alice,

        signing_private_key=(
            context["alice_private"]
        ),

        plaintext=b"Orchestrated secure message",
    )

    plaintext = decrypt_secure_message(

        session=bob,

        trusted_signing_public_key=(
            context["alice_public"]
        ),

        envelope=envelope,
    )

    assert plaintext == (
        b"Orchestrated secure message"
    )

def test_invalid_local_signing_key(context):

    with pytest.raises(InvalidSigningKeyError):

        HandshakeOrchestrator(

            session_manager=(
                context["alice_manager"]
            ),

            signing_private_key=None,
        )

@pytest.mark.parametrize(
    "key",
    [None, b"invalid", "invalid", {}],
)
def test_invalid_peer_key(context, key):

    bob = context["bob_manager"]

    with pytest.raises(
        InvalidVerificationKeyError
    ):

        context["alice"].start_handshake(

            peer_user_id=bob.local_user_id,

            peer_device_id=bob.local_device_id,

            trusted_peer_signing_key=key,
        )

    assert context["alice"].pending_count == 0

def test_duplicate_init_rejected(context):

    initiation = start(context)

    respond(context, initiation)

    with pytest.raises(DuplicateSessionError):

        respond(
            context,
            initiation,
        )

    assert context["bob"].pending_count == 1

def test_duplicate_response_rejected(context):

    initiation = start(context)

    response = respond(
        context,
        initiation,
    )

    session_id = initiation.session.session_id

    raw_frame = relay(

        response.outgoing_frame,

        context["bob_manager"],
    )

    context["alice"].handle_handshake_response(

        session_id=session_id,

        raw_frame=raw_frame,
    )

    with pytest.raises(HandshakeStateError):

        context["alice"].handle_handshake_response(

            session_id=session_id,

            raw_frame=raw_frame,
        )

    assert context["alice"].pending_count == 1

    assert (
        context["alice_manager"]
        .get_session_info(session_id).state
        == SessionState.CONFIRMING
    )

def test_unknown_session_rejected(context):

    with pytest.raises(SessionNotFoundError):

        context["alice"].handle_handshake_response(

            session_id=str(uuid.uuid4()),

            raw_frame="{}",
        )

def test_replayed_init_after_completion(context):

    initiation = start(context)

    response = respond(
        context,
        initiation,
    )

    session_id = initiation.session.session_id

    proof = (
        context["alice"].handle_handshake_response(

            session_id=session_id,

            raw_frame=relay(

                response.outgoing_frame,

                context["bob_manager"],
            ),
        )
    )

    final = context["bob"].handle_confirmation(

        session_id=session_id,

        raw_frame=relay(

            proof.outgoing_frame,

            context["alice_manager"],
        ),
    )

    context["alice"].handle_confirmation(

        session_id=session_id,

        raw_frame=relay(

            final.outgoing_frame,

            context["bob_manager"],
        ),
    )

    with pytest.raises(DuplicateSessionError):

        respond(context, initiation)

    assert (
        context["bob_manager"]
        .require_active_session(session_id).state
        == SessionState.ACTIVE
    )

def test_wrong_trusted_key_rejected(context):

    initiation = start(context)

    _, wrong_public_key = (
        generate_ed25519_keypair()
    )

    alice = context["alice_manager"]

    with pytest.raises(
        HandshakeAuthenticationError
    ):

        context["bob"].handle_handshake_init(

            raw_frame=relay(

                initiation.outgoing_frame,

                alice,
            ),

            session_id=(
                initiation.session.session_id
            ),

            peer_user_id=alice.local_user_id,

            peer_device_id=alice.local_device_id,

            trusted_peer_signing_key=(
                wrong_public_key
            ),
        )

    assert context["bob"].pending_count == 0

    assert len(
        context["bob_manager"]
        .get_handshake_registry()
    ) == 0

def test_failed_confirmation_cleans_pending(
    context,
):

    import base64

    proof = initiate_confirmation(
        context
    )

    session_id = proof.session.session_id

    modified = deepcopy(
        proof.outgoing_frame
    )

    payload = modified["data"]["payload"]

    raw = base64.b64decode(
        payload["proof"]
    )

    payload["proof"] = base64.b64encode(

        bytes([raw[0] ^ 1]) + raw[1:]

    ).decode("ascii")

    with pytest.raises(
        ConfirmationAuthenticationError
    ):

        context["bob"].handle_confirmation(

            session_id=session_id,

            raw_frame=relay(

                modified,

                context["alice_manager"],
            ),
        )

    assert context["bob"].pending_count == 0

    assert (
        context["bob_manager"]
        .get_session_info(session_id).state
        == SessionState.CLOSED
    )

def test_invalid_response_frame_preserves_pending(
    context,
):

    initiation = start(context)

    session_id = initiation.session.session_id

    with pytest.raises(ProtocolError):

        context["alice"].handle_handshake_response(

            session_id=session_id,

            raw_frame="{}",
        )

    assert context["alice"].pending_count == 1

    assert (
        context["alice_manager"]
        .get_session_info(session_id).state
        == SessionState.NEGOTIATING
    )

    response = respond(context, initiation)

    action = (
        context["alice"].handle_handshake_response(

            session_id=session_id,

            raw_frame=relay(

                response.outgoing_frame,

                context["bob_manager"],
            ),
        )
    )

    assert action.session.state == (
        SessionState.CONFIRMING
    )

def test_abort_pending_handshake(context):

    action = start(context)

    session_id = action.session.session_id

    assert context["alice"].abort_handshake(
        session_id
    )

    assert context["alice"].pending_count == 0

    assert (
        context["alice_manager"]
        .get_session_info(session_id).state
        == SessionState.CLOSED
    )

    assert not (
        context["alice"].abort_handshake(
            session_id
        )
    )

def test_abort_preserves_active_session(context):

    action, _ = complete(context)

    session_id = action.session.session_id

    assert not (
        context["alice"].abort_handshake(
            session_id
        )
    )

    assert (
        context["alice_manager"]
        .require_active_session(session_id).state
        == SessionState.ACTIVE
    )

def test_expired_handshake_cleanup(
    context,
    monkeypatch,
):

    clock = [1000.0]

    monkeypatch.setattr(

        "client.protocol.session.time.monotonic",

        lambda: clock[0],
    )

    action = start(context)

    session_id = action.session.session_id

    session = (
        context["alice_manager"]
        .get_session(session_id)
    )

    clock[0] += 3600

    assert session.state == (
        SessionState.EXPIRED
    )

    assert (
        context["alice"].cleanup_inactive()
        == 1
    )

    assert context["alice"].pending_count == 0

    with pytest.raises(SessionNotFoundError):

        context["alice_manager"].get_session(
            session_id
        )

def test_manager_closure_cleans_handshakes(
    context,
):

    action = start(context)

    session_id = action.session.session_id

    orchestrator = context["alice"]

    pending = orchestrator._pending[session_id]

    controller = pending.initiator

    context["alice_manager"].close()

    assert pending.session.state == (
        SessionState.CLOSED
    )

    assert orchestrator._pending == {}

    assert (
        controller._ephemeral_private_key
        is None
    )

    assert (
        controller._signing_private_key
        is None
    )

    assert (
        orchestrator._signing_private_key
        is None
    )

def test_close_clears_confirmation_keys(context):

    proof = initiate_confirmation(
        context
    )

    session_id = proof.session.session_id

    pending = (
        context["alice"]
        ._pending[session_id]
    )

    controller = pending.confirmation

    context["alice_manager"].close()

    assert controller.finished

    assert (
        controller._local_confirmation_key
        is None
    )

    assert (
        controller._peer_confirmation_key
        is None
    )

    assert context["alice"]._pending == {}

def test_closed_manager_rejects_handshake(
    context,
):

    context["alice_manager"].close()

    with pytest.raises(
        SessionManagerClosedError
    ):

        start(context)

def test_concurrent_duplicate_init(context):

    initiation = start(context)

    def receive(_):

        try:

            respond(context, initiation)

            return "accepted"

        except DuplicateSessionError:

            return "rejected"

    with ThreadPoolExecutor(
        max_workers=8
    ) as executor:

        results = list(
            executor.map(
                receive,
                range(16),
            )
        )

    assert results.count("accepted") == 1

    assert results.count("rejected") == 15

    assert context["bob"].pending_count == 1

def test_close_during_handshake(
    context,
    monkeypatch,
):

    entered = Event()
    release = Event()
    closing = Event()

    original_start = (
        handshake_orchestrator
        .InitiatorHandshake.start
    )

    def blocked_start(self):

        result = original_start(self)

        entered.set()

        if not release.wait(timeout=5):

            raise RuntimeError(
                "test synchronization timeout"
            )

        return result

    monkeypatch.setattr(

        handshake_orchestrator.InitiatorHandshake,

        "start",

        blocked_start,
    )

    def close_manager():

        closing.set()

        return context["alice_manager"].close()

    with ThreadPoolExecutor(
        max_workers=2
    ) as executor:

        operation = executor.submit(
            start,
            context,
        )

        try:

            assert entered.wait(timeout=5)

            closure = executor.submit(
                close_manager
            )

            assert closing.wait(timeout=5)

            # The handshake holds the manager lock.

            assert not closure.done()

        finally:

            release.set()

        action = operation.result(
            timeout=10
        )

        assert closure.result(
            timeout=10
        ) == 1

    assert action.session.state == (
        SessionState.NEGOTIATING
    )

    assert context["alice_manager"].closed

    assert context["alice"]._pending == {}

    assert (
        context["alice"]._signing_private_key
        is None
    )