import json
import uuid

import pytest

from client.domain.context import AccountScope
from client.protocol import (
    FrameDispatcher,
    ProtocolError,
    SessionState,
    TransportNotice,
)
from test_handshake_orchestrator import context, relay, start


def dispatcher(ctx, name, key="trusted"):

    manager = ctx[name + "_manager"]
    peer = "bob" if name == "alice" else "alice"
    remote = ctx[peer + "_manager"]
    scope = AccountScope("https://test.example", manager.local_user_id)

    def resolve(account, user, device):

        if (account, user, device) != (
            scope, remote.local_user_id, remote.local_device_id
        ):
            return None

        return ctx[peer + "_public"] if key == "trusted" else key

    return FrameDispatcher(
        orchestrator=ctx[name], scope=scope, resolve_key=resolve
    )


def test_dispatch_exchange(context):

    alice = dispatcher(context, "alice", None)
    bob = dispatcher(context, "bob")
    a = context["alice_manager"]
    b = context["bob_manager"]

    init = start(context)
    response = bob.dispatch(relay(init.outgoing_frame, a).encode())
    raw = relay(response.outgoing_frame, b)

    wrong = json.loads(raw)
    wrong["data"]["payload"]["session_id"] = str(uuid.uuid4())

    for invalid in (json.dumps(wrong), relay(init.outgoing_frame, a)):
        with pytest.raises(ProtocolError):
            alice.dispatch(invalid)

    proof = alice.dispatch(raw)

    with pytest.raises(ProtocolError):
        alice.dispatch(raw)

    incoming = relay(proof.outgoing_frame, a)
    final = bob.dispatch(incoming)
    assert final.session.state == SessionState.ACTIVE

    with pytest.raises(ProtocolError):
        bob.dispatch(incoming)

    done = alice.dispatch(relay(final.outgoing_frame, b))
    assert done.session.state == SessionState.ACTIVE
    assert done.outgoing_frame is None


@pytest.mark.parametrize("raw", [
    "{", '{"v":1,"v":1}', "null",
    '{"v":1,"type":"unknown","data":{}}',
    '{"v":1,"type":"message","data":{"version":1,"plaintext":"x"}}',
    '{"v":1,"type":"error","code":1,"detail":"x"}',
    '{"v":1,"type":"key_exchange_ack","data":{}}',
    '{"v":true,"type":"error","code":"x","detail":"x"}',
])
def test_reject_frame(context, raw):

    with pytest.raises(ProtocolError):
        dispatcher(context, "bob").dispatch(raw)


@pytest.mark.parametrize("field", [
    "recipient_id", "recipient_device_id", "sender_id", "sender_device_id",
    "extra", "missing", "version", "identity", "unknown", "wrong_key",
])
def test_no_registration(context, field):

    frame = json.loads(relay(start(context).outgoing_frame, context["alice_manager"]))
    data = frame["data"]
    key = "trusted"

    if field == "missing":
        del data["recipient_id"]
    elif field == "version":
        frame["v"] = 2
    elif field == "identity":
        data["payload"]["initiator_user_id"] = str(uuid.uuid4())
    elif field == "unknown":
        key = None
    elif field == "wrong_key":
        key = context["bob_public"]
    else:
        data[field] = str(uuid.uuid4())

    with pytest.raises(ProtocolError):
        dispatcher(context, "bob", key).dispatch(json.dumps(frame))

    assert not context["bob"].pending_count
    assert not len(context["bob_manager"].get_handshake_registry())


def test_notices_do_not_authorize(context):

    action = start(context)
    alice = dispatcher(context, "alice")
    sid = action.session.session_id

    for notice in (
        {"type": "error", "code": "device_offline", "detail": "offline"},
        {"type": "key_exchange_ack", "data": {
            "session_id": sid, "payload_type": "confirmation",
        }},
    ):
        result = alice.dispatch(json.dumps({"v": 1, **notice}))
        assert isinstance(result, TransportNotice)
        assert context["alice_manager"].get_session_info(sid) == action.session


def error_with(ref):

    return json.dumps({
        "v": 1, "type": "error", "code": "device_revoked", "detail": "revoked", "ref": ref,
    })


def reference(**overrides):

    return {
        "recipient_device_id": str(uuid.uuid4()),
        "session_id": str(uuid.uuid4()),
        "sequence": 2**64 - 1,
        **overrides,
    }


def test_error_notice_keeps_the_message_reference(context):

    ref = reference()
    result = dispatcher(context, "alice").dispatch(error_with(ref))

    assert (result.code, result.session_id) == ("device_revoked", None)
    assert ref == {name: getattr(result.ref, name) for name in ref}


@pytest.mark.parametrize("ref", [
    None, [], "x", {}, reference(extra=1), reference(sequence="1"), reference(sequence=True),
    reference(sequence=-1), reference(sequence=2**64), reference(session_id="x"),
    reference(recipient_device_id=None),
])
def test_malformed_error_reference_is_rejected(context, ref):

    with pytest.raises(ProtocolError):
        dispatcher(context, "alice").dispatch(error_with(ref))
