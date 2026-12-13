import json
import uuid

import pytest

from client.protocol import (
    AmbiguousSessionError,
    ConfirmationAuthenticationError,
    InvalidVerificationKeyError,
    ProtocolError,
    ReplayRejectedError,
    SessionState,
    TransportNotice,
)
from test_messaging_adapter import Endpoint, connect, corrupt, pair


def test_simultaneous_handshakes(pair):

    a, b = pair
    left = a.api.start_handshake(**b.peer)
    right = b.api.start_handshake(**a.peer)
    first, second = left.session.session_id, right.session.session_id

    for _ in range(4):
        incoming_a = b.relay(right.outgoing_frame)
        incoming_b = a.relay(left.outgoing_frame)
        left = a.api.receive_frame(incoming_a)
        right = b.api.receive_frame(incoming_b)

    with pytest.raises(AmbiguousSessionError):
        a.send(b)

    for sid in (first, second):
        raw = a.send(b, sid=sid)
        assert b.api.receive_frame(raw).header.sequence == 1


def test_isolated_devices_and_peers(pair):

    a, b = pair
    other = Endpoint(a.keys, user=b.user)
    third = Endpoint(a.keys)
    connect(a, b)
    connect(a, other)
    connect(a, third)
    raw = a.send(b)

    with pytest.raises(ProtocolError):
        other.api.receive_frame(raw)

    assert a.api.invalidate_peer(b.device) == 1

    with pytest.raises(ProtocolError):
        a.send(b)

    for endpoint in (other, third):
        result = endpoint.api.receive_frame(a.send(endpoint))
        assert result.header.recipient_device_id == endpoint.device
        endpoint.api.close()


def test_server_scope(pair):

    a, b = pair
    other = Endpoint(a.keys, user=a.user, server="https://other.example")

    with pytest.raises(InvalidVerificationKeyError):
        other.api.start_handshake(**b.peer)

    connect(a, b)

    with pytest.raises(ProtocolError):
        other.api.receive_frame(b.send(a))

    other.api.close()


def test_untrusted_notices_and_metadata(pair):

    a, b = pair
    sid = connect(a, b)
    before = b.api.get_session_info(sid)

    for notice in (
        dict(type="key_exchange_ack", data=dict(session_id=sid, payload_type="init")),
        dict(type="error", code="device_offline", detail="spoof"),
    ):
        result = b.api.receive_frame(json.dumps(dict(v=1, **notice)))
        assert isinstance(result, TransportNotice)
        assert b.api.get_session_info(sid) == before

    raw = a.send(b)
    forged = json.loads(raw)
    forged["data"].update(id=str(uuid.uuid4()), created_at="forged")
    result = b.api.receive_frame(json.dumps(forged))
    assert result.unsigned_created_at == "forged"
    assert "created_at" not in result.header.to_dict()

    with pytest.raises(ReplayRejectedError):
        b.api.receive_frame(raw)


def test_bad_proof_and_recovery(pair):

    a, b = pair
    active = connect(a, b)
    init = a.api.start_handshake(**b.peer)
    response = b.api.receive_frame(a.relay(init.outgoing_frame))
    proof = a.api.receive_frame(b.relay(response.outgoing_frame))
    sid = proof.session.session_id
    raw = a.relay(proof.outgoing_frame)

    with pytest.raises(ProtocolError):
        b.api.receive_frame(raw.replace('"proof":', '"proof":"x","proof":'))

    assert b.api.get_session_info(sid).state == SessionState.CONFIRMING
    fake = json.loads(raw)
    corrupt(fake["data"]["payload"], "proof")

    with pytest.raises(ConfirmationAuthenticationError):
        b.api.receive_frame(json.dumps(fake))

    assert b.api.get_session_info(sid).state == SessionState.CLOSED
    assert not b.api.abort_handshake(sid)
    assert a.api.abort_handshake(sid)
    assert b.api.receive_frame(a.send(b, sid=active)).header.sequence == 1
    assert connect(a, b) != sid


def test_no_downgrade_or_fallback(pair):

    a, b = pair
    sid = connect(a, b)

    for raw in ("{", '{"v":1,"type":"message","data":{"plaintext":"secret"}}'):
        with pytest.raises(ProtocolError) as error:
            b.api.receive_frame(raw)
        assert "secret" not in str(error.value)

    with pytest.raises(ProtocolError):
        a.send(b, text="secret")

    assert a.api.get_session_info(sid).sent_count == 0
