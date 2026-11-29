import uuid

import pytest
from starlette.websockets import WebSocketDisconnect

from .conftest import b64, envelope


def test_legacy_plaintext_flow(make_account, client):
    alice, bob = make_account(), make_account()
    with bob.ws() as bob_ws, alice.ws() as alice_ws:
        alice_ws.send_json({"recipient_id": bob.id, "ciphertext": "hello", "nonce": None})
        frame = bob_ws.receive_json()
        assert frame["type"] == "message" and frame["data"]["ciphertext"] == "hello"
        assert alice_ws.receive_json()["data"]["id"] == frame["data"]["id"]
    history = client.get(f"/messages?peer_id={bob.id}", headers=alice.headers).json()
    assert [m["ciphertext"] for m in history] == ["hello"]


def test_encrypted_envelope_routed_to_device(make_account, client):
    alice, bob = make_account(), make_account()
    alice_device = alice.register_device()
    bob_phone, bob_pc = bob.register_device("phone"), bob.register_device("pc")
    with bob.ws(bob_phone["id"]) as phone_ws, bob.ws(bob_pc["id"]) as pc_ws, alice.ws(alice_device["id"]) as alice_ws:
        message = envelope(bob, bob_phone, sequence=2**64 - 1)
        alice_ws.send_json(message)
        frame = phone_ws.receive_json()
        assert frame["type"] == "message"
        data = frame["data"]
        assert data["sender_device_id"] == alice_device["id"]
        assert data["ciphertext"] == message["data"]["ciphertext"]
        assert data["sequence"] == 2**64 - 1
        assert alice_ws.receive_json()["data"]["id"] == data["id"]
        alice_ws.send_json(envelope(bob, bob_pc, sequence=1))
        assert pc_ws.receive_json()["data"]["recipient_device_id"] == bob_pc["id"]
    by_device = client.get(f"/messages?peer_id={alice.id}&device_id={bob_pc['id']}", headers=bob.headers).json()
    assert [m["sequence"] for m in by_device] == [1]


def test_key_exchange_type_stored_and_filtered(make_account, client):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    with alice.ws(alice_device["id"]) as ws:
        handshake = envelope(bob, bob_device, sequence=1, ciphertext=b64(10))
        handshake["type"] = "key_exchange"
        ws.send_json(handshake)
        assert ws.receive_json()["type"] == "key_exchange"
        ws.send_json(envelope(bob, bob_device, sequence=2))
        ws.receive_json()
    only = client.get(f"/messages?peer_id={bob.id}&type=key_exchange", headers=alice.headers).json()
    assert [m["type"] for m in only] == ["key_exchange"]


def error_code(ws, payload) -> str:
    ws.send_json(payload)
    frame = ws.receive_json()
    assert frame["type"] == "error"
    return frame["code"]


def test_invalid_messages_rejected(make_account):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    with alice.ws(alice_device["id"]) as ws:
        assert error_code(ws, {"garbage": True}) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, nonce=b64(11))) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, signature=b64(63))) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, ciphertext=b64(8))) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, sequence=0)) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, sequence=2**64)) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, signature=None)) == "invalid_message"
        ws.send_text("not json")
        assert ws.receive_json()["code"] == "invalid_message"


def test_unknown_recipient_and_device(make_account):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    with alice.ws(alice_device["id"]) as ws:
        missing_user = envelope(bob, bob_device, recipient_id=str(uuid.uuid4()))
        assert error_code(ws, missing_user) == "recipient_not_found"
        missing_device = envelope(bob, {"id": str(uuid.uuid4())})
        assert error_code(ws, missing_device) == "device_not_found"
        other = make_account().register_device()
        assert error_code(ws, envelope(bob, other)) == "device_not_found"


def test_v2_requires_connection_device(make_account):
    alice, bob = make_account(), make_account()
    bob_device = bob.register_device()
    with alice.ws() as ws:
        assert error_code(ws, envelope(bob, bob_device)) == "device_required"


def test_duplicate_sequence_rejected(make_account):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    with alice.ws(alice_device["id"]) as ws:
        ws.send_json(envelope(bob, bob_device, sequence=5))
        ws.receive_json()
        assert error_code(ws, envelope(bob, bob_device, sequence=5)) == "duplicate_sequence"
        ws.send_json(envelope(bob, bob_device, sequence=6))
        assert ws.receive_json()["type"] == "message"


def test_revoked_devices(make_account, client):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    client.delete(f"/devices/{bob_device['id']}", headers=bob.headers)
    with alice.ws(alice_device["id"]) as ws:
        assert error_code(ws, envelope(bob, bob_device)) == "device_revoked"
    with pytest.raises(WebSocketDisconnect) as closed:
        with bob.ws(bob_device["id"]):
            pass
    assert closed.value.code == 4403


def test_revoke_closes_live_connection(make_account, client):
    alice = make_account()
    device = alice.register_device()
    with alice.ws(device["id"]) as ws:
        client.delete(f"/devices/{device['id']}", headers=alice.headers)
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 4403


def test_bad_token_and_foreign_device(make_account, client):
    alice, bob = make_account(), make_account()
    bob_device = bob.register_device()
    with pytest.raises(WebSocketDisconnect) as closed:
        with client.websocket_connect("/ws?token=bad"):
            pass
    assert closed.value.code == 4401
    with pytest.raises(WebSocketDisconnect) as closed:
        with alice.ws(bob_device["id"]):
            pass
    assert closed.value.code == 4403
