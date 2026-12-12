import json

from concurrent.futures import ThreadPoolExecutor
from threading import Event

import pytest

from client.protocol import (
    DuplicateSessionError,
    HandshakeOrchestrator,
    ProtocolError,
    SessionLimitError,
    SessionManagerClosedError,
    SessionStateError,
)
from client.protocol import messaging_adapter, confirmation
from test_messaging_adapter import Endpoint, connect, pair


@pytest.mark.parametrize("operation", ["peer", "session", "expiry"])
def test_manager_cleanup(pair, monkeypatch, operation):

    a, b = pair
    clock = [1]
    monkeypatch.setattr("client.protocol.session.time.monotonic", lambda: clock[0])
    sid = a.api.start_handshake(**b.peer).session.session_id
    manager = a.api._manager
    pending = a.api._handshake._pending
    controller = pending[sid].initiator

    if operation == "session":
        manager.close_session(sid)
    elif operation == "peer":
        assert manager.close_sessions_for_peer(b.device) == 1
    else:
        clock[0] += 10**10
        assert manager.cleanup_inactive() == 1

    assert not pending
    assert controller._ephemeral_private_key is None
    assert controller._signing_private_key is None


def test_manager_ownership(pair):

    a, b = pair
    manager = a.api._manager
    registry = manager.get_handshake_registry()
    candidate = manager.create_initiator_session(**b.peer)

    with pytest.raises(SessionStateError):
        HandshakeOrchestrator(session_manager=manager, signing_private_key=a.secret)

    a.api.close()
    assert not a.api.close()

    with pytest.raises(SessionStateError):
        registry.register(candidate)

    with pytest.raises(SessionManagerClosedError):
        a.api.start_handshake(**b.peer)


def test_tombstone(pair):

    a, b = pair
    action = a.api.start_handshake(**b.peer)
    init = a.relay(action.outgoing_frame)
    b.api.receive_frame(init)
    b.api.close_peer(a.device)
    assert b.api.cleanup_inactive() == 1

    with pytest.raises(DuplicateSessionError):
        b.api.receive_frame(init)


def test_pending_limit(pair):

    a, b = pair
    sid = connect(a, b)
    actions = [a.api.start_handshake(**b.peer) for _ in range(64)]

    with pytest.raises(SessionLimitError):
        a.api.start_handshake(**b.peer)

    assert a.api.abort_handshake(actions[0].session.session_id)
    a.api.start_handshake(**b.peer)
    assert b.api.receive_frame(a.send(b, sid=sid)).header.sequence == 1


def test_limit_retry_and_renewal(pair):

    _, b = pair
    a = Endpoint(b.keys, max_messages=1)
    old = connect(a, b)
    raw = a.send(b)
    original = json.loads(raw)
    assert b.api.receive_frame(raw).header.sequence == 1

    with pytest.raises(SessionLimitError):
        a.send(b)

    assert original == json.loads(raw)
    assert a.api.get_session_info(old).sent_count == 1
    session = a.api._manager.get_session(old)
    a.api.close_session(old)
    assert session._peer_signing_key is None
    b.api.close_session(old)
    assert connect(a, b) != old

    with pytest.raises(ProtocolError):
        b.api.receive_frame(raw)

    assert b.api.receive_frame(a.send(b)).header.sequence == 1
    a.api.close()


@pytest.mark.parametrize("stage", ["confirmation", "encryption"])
def test_close_under_load(pair, monkeypatch, stage):

    a, b = pair
    entered, release, closing = Event(), Event(), Event()

    if stage == "confirmation":
        init = a.api.start_handshake(**b.peer)
        response = b.api.receive_frame(a.relay(init.outgoing_frame))
        proof = a.api.receive_frame(b.relay(response.outgoing_frame))
        sid = proof.session.session_id
        controller = b.api._handshake._pending[sid].confirmation
        owner, method = confirmation.KeyConfirmationController, "respond"

        def operation():
            return b.api.receive_frame(a.relay(proof.outgoing_frame))

    else:
        sid = connect(a, b)
        owner, method = messaging_adapter, "encrypt_secure_message"

        def operation():
            return b.send(a)

    session = b.api._manager.get_session(sid)
    original = getattr(owner, method)

    def blocked(*args, **kwargs):
        entered.set()
        assert release.wait(5)
        return original(*args, **kwargs)

    def close():
        closing.set()
        return b.api.close()

    monkeypatch.setattr(owner, method, blocked)

    with ThreadPoolExecutor(2) as pool:
        work = pool.submit(operation)
        assert entered.wait(5)
        stop = pool.submit(close)
        assert closing.wait(5)
        assert not stop.done()
        release.set()
        work.result(timeout=5)
        assert stop.result(timeout=5) == 1

    assert session._peer_signing_key is None
    assert session._send_key is None
    assert b.api._handshake._signing_private_key is None
    assert not b.api._handshake._pending

    if stage == "confirmation":
        assert controller.finished
        assert controller._local_confirmation_key is None
        assert controller._peer_confirmation_key is None
