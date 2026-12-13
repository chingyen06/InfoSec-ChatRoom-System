from .conftest import b64, confirmation, handshake, key_exchange, new_session_id


def error_code(ws, payload) -> str:
    ws.send_json(payload)
    frame = ws.receive_json()
    assert frame["type"] == "error", frame
    return frame["code"]


def pair(make_account):
    alice, bob = make_account(), make_account()
    return alice, alice.register_device(), bob, bob.register_device()


def assert_relayed(sender_ws, recipient_ws, sender, sender_device, payload) -> None:
    frame = recipient_ws.receive_json()
    assert frame["type"] == "key_exchange"
    assert frame["data"]["sender_id"] == sender.id
    assert frame["data"]["sender_device_id"] == sender_device["id"]
    assert frame["data"]["payload"] == payload
    ack = sender_ws.receive_json()
    assert ack == {
        "v": 1,
        "type": "key_exchange_ack",
        "data": {"session_id": payload["session_id"], "payload_type": payload["type"]},
    }


def test_full_handshake_relayed_to_devices_only(make_account, client):
    alice, alice_device, bob, bob_device = pair(make_account)
    bob_other = bob.register_device("other")
    session = new_session_id()
    init = handshake("init", session, alice, alice_device, bob, bob_device)
    response = handshake("response", session, alice, alice_device, bob, bob_device)
    initiator_confirm = confirmation(session, "initiator")
    responder_confirm = confirmation(session, "responder")
    with (
        alice.ws(alice_device["id"]) as alice_ws,
        bob.ws(bob_device["id"]) as bob_ws,
        bob.ws(bob_other["id"]) as other_ws,
    ):
        alice_ws.send_json(key_exchange(bob, bob_device, init))
        assert_relayed(alice_ws, bob_ws, alice, alice_device, init)
        bob_ws.send_json(key_exchange(alice, alice_device, response))
        assert_relayed(bob_ws, alice_ws, bob, bob_device, response)
        alice_ws.send_json(key_exchange(bob, bob_device, initiator_confirm))
        assert_relayed(alice_ws, bob_ws, alice, alice_device, initiator_confirm)
        bob_ws.send_json(key_exchange(alice, alice_device, responder_confirm))
        assert_relayed(bob_ws, alice_ws, bob, bob_device, responder_confirm)
        bob_other_probe = key_exchange(alice, alice_device, confirmation(new_session_id(), "responder"))
        assert error_code(other_ws, bob_other_probe) == "unknown_session"
    history = client.get(f"/messages?peer_id={bob.id}", headers=alice.headers).json()
    assert history == []


def test_identity_must_match_connection(make_account):
    alice, alice_device, bob, bob_device = pair(make_account)
    alice_spare = alice.register_device("spare")
    carol = make_account()
    carol_device = carol.register_device()
    session = new_session_id()
    with alice.ws(alice_device["id"]) as alice_ws, bob.ws(bob_device["id"]):
        forged_device = handshake("init", session, alice, alice_spare, bob, bob_device)
        assert error_code(alice_ws, key_exchange(bob, bob_device, forged_device)) == "identity_mismatch"
        forged_user = handshake("init", session, carol, carol_device, bob, bob_device)
        assert error_code(alice_ws, key_exchange(bob, bob_device, forged_user)) == "identity_mismatch"
        misrouted = handshake("init", session, alice, alice_device, carol, carol_device)
        assert error_code(alice_ws, key_exchange(bob, bob_device, misrouted)) == "identity_mismatch"
        response_from_initiator = handshake("response", session, alice, alice_device, bob, bob_device)
        assert error_code(alice_ws, key_exchange(bob, bob_device, response_from_initiator)) == "identity_mismatch"


def test_response_and_confirmation_require_pending_handshake(make_account):
    alice, alice_device, bob, bob_device = pair(make_account)
    session = new_session_id()
    with alice.ws(alice_device["id"]) as alice_ws, bob.ws(bob_device["id"]) as bob_ws:
        response = handshake("response", session, alice, alice_device, bob, bob_device)
        assert error_code(bob_ws, key_exchange(alice, alice_device, response)) == "unknown_session"
        assert error_code(alice_ws, key_exchange(bob, bob_device, confirmation(session, "initiator"))) == "unknown_session"

        alice_ws.send_json(key_exchange(bob, bob_device, handshake("init", session, alice, alice_device, bob, bob_device)))
        bob_ws.receive_json()
        alice_ws.receive_json()
        assert error_code(alice_ws, key_exchange(bob, bob_device, confirmation(session, "responder"))) == "identity_mismatch"
        assert error_code(bob_ws, key_exchange(alice, alice_device, confirmation(session, "initiator"))) == "identity_mismatch"


def test_session_id_cannot_be_rebound(make_account):
    alice, alice_device, bob, bob_device = pair(make_account)
    carol = make_account()
    carol_device = carol.register_device()
    session = new_session_id()
    init = handshake("init", session, alice, alice_device, bob, bob_device)
    with alice.ws(alice_device["id"]) as alice_ws, bob.ws(bob_device["id"]) as bob_ws, carol.ws(carol_device["id"]) as carol_ws:
        alice_ws.send_json(key_exchange(bob, bob_device, init))
        bob_ws.receive_json()
        alice_ws.receive_json()
        alice_ws.send_json(key_exchange(bob, bob_device, init))
        assert_relayed(alice_ws, bob_ws, alice, alice_device, init)
        hijack = handshake("init", session, carol, carol_device, bob, bob_device)
        assert error_code(carol_ws, key_exchange(bob, bob_device, hijack)) == "session_conflict"
        hijack_confirm = confirmation(session, "initiator")
        assert error_code(carol_ws, key_exchange(bob, bob_device, hijack_confirm)) == "identity_mismatch"


def test_offline_recipient_and_missing_device(make_account):
    alice, alice_device, bob, bob_device = pair(make_account)
    init = handshake("init", new_session_id(), alice, alice_device, bob, bob_device)
    with alice.ws(alice_device["id"]) as ws:
        assert error_code(ws, key_exchange(bob, bob_device, init)) == "device_offline"
    with alice.ws() as ws:
        assert error_code(ws, key_exchange(bob, bob_device, init)) == "device_required"


def test_invalid_payloads_rejected(make_account):
    alice, alice_device, bob, bob_device = pair(make_account)
    session = new_session_id()

    def init(**overrides):
        return key_exchange(bob, bob_device, handshake("init", session, alice, alice_device, bob, bob_device, **overrides))

    with alice.ws(alice_device["id"]) as ws, bob.ws(bob_device["id"]):
        assert error_code(ws, init(init_hash=b64(32))) == "invalid_message"
        assert error_code(ws, init(version=1)) == "invalid_message"
        assert error_code(ws, init(version=True)) == "invalid_message"
        assert error_code(ws, init(ephemeral_public_key=b64(31))) == "invalid_message"
        assert error_code(ws, init(signature=b64(63))) == "invalid_message"
        upper = handshake("init", session.upper(), alice, alice_device, bob, bob_device)
        assert error_code(ws, key_exchange(bob, bob_device, upper)) == "invalid_message"
        assert error_code(ws, init(extra="x")) == "invalid_message"
        assert error_code(ws, init(type="unknown")) == "invalid_message"
        response = handshake("response", session, alice, alice_device, bob, bob_device, init_hash=None)
        assert error_code(ws, key_exchange(bob, bob_device, response)) == "invalid_message"
        assert error_code(ws, key_exchange(bob, bob_device, confirmation(session, "observer"))) == "invalid_message"
        assert error_code(ws, key_exchange(bob, bob_device, confirmation(session, "initiator", proof=b64(31)))) == "invalid_message"
        assert error_code(ws, key_exchange(bob, bob_device, confirmation(session, "initiator", version=3))) == "invalid_message"
        plaintext = {"v": 1, "type": "key_exchange", "data": {"recipient_id": bob.id, "recipient_device_id": bob_device["id"], "payload": "hello"}}
        assert error_code(ws, plaintext) == "invalid_message"
        frame = key_exchange(bob, bob_device, handshake("init", session, alice, alice_device, bob, bob_device))
        frame["data"]["sender_device_id"] = alice_device["id"]
        assert error_code(ws, frame) == "invalid_message"
