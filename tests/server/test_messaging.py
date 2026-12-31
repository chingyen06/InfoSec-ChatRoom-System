import base64
import json
import uuid

import pytest
from sqlalchemy.exc import OperationalError
from starlette.websockets import WebSocketDisconnect

from app.database import database
from app.models import Message

from .conftest import b64, envelope, handshake, key_exchange, new_session_id, non_canonical_base64


def test_plaintext_between_accounts_without_devices_is_rejected(make_account, client):
    alice, bob = make_account(), make_account()
    plaintext = {"recipient_id": bob.id, "ciphertext": "hello", "nonce": None}
    with alice.ws() as ws:
        assert error_code(ws, plaintext) == "downgrade_rejected"
        assert error_code(ws, {"v": 1, "type": "message", "data": {**plaintext, "version": 1}}) == "downgrade_rejected"
    assert client.get(f"/messages?peer_id={bob.id}", headers=alice.headers).json() == []


def test_stored_plaintext_remains_readable(make_account, client):
    alice, bob = make_account(), make_account()
    with database.session_factory() as session:
        session.add(Message(version=1, sender_id=alice.id, recipient_id=bob.id, ciphertext="old"))
        session.commit()
    history = client.get(f"/messages?peer_id={alice.id}", headers=bob.headers).json()
    assert [(m["version"], m["ciphertext"]) for m in history] == [(1, "old")]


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
        assert data["session_id"] == message["data"]["session_id"]
        assert alice_ws.receive_json()["data"]["id"] == data["id"]
        alice_ws.send_json(envelope(bob, bob_pc, sequence=1))
        assert pc_ws.receive_json()["data"]["recipient_device_id"] == bob_pc["id"]
    by_device = client.get(f"/messages?peer_id={alice.id}&device_id={bob_pc['id']}", headers=bob.headers).json()
    assert [m["sequence"] for m in by_device] == [1]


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


def test_session_id_must_be_canonical_uuid_v4(make_account):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    with alice.ws(alice_device["id"]) as ws:
        message = envelope(bob, bob_device)
        del message["data"]["session_id"]
        assert error_code(ws, message) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, session_id=str(uuid.uuid1()))) == "invalid_message"
        upper = new_session_id().upper()
        assert error_code(ws, envelope(bob, bob_device, session_id=upper)) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, session_id=uuid.uuid4().hex)) == "invalid_message"


def test_strict_json_and_types(make_account):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    zeros = base64.b64encode(bytes(64)).decode()
    with alice.ws(alice_device["id"]) as ws:
        assert error_code(ws, envelope(bob, bob_device, signature=non_canonical_base64(zeros))) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, sequence="5")) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, sequence=True)) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, version="2")) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, version=3)) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, sender_id=alice.id)) == "invalid_message"
        assert error_code(ws, envelope(bob, bob_device, sender_device_id=alice_device["id"])) == "invalid_message"
        assert error_code(ws, {**envelope(bob, bob_device), "v": 2}) == "invalid_message"
        raw = json.dumps(envelope(bob, bob_device))
        for text in (
            raw.replace('"sequence": 1', '"sequence": 1.0'),
            raw.replace('"sequence": 1', '"sequence": NaN'),
            raw.replace('"sequence": 1', '"sequence": 1, "sequence": 2'),
            "[]",
        ):
            ws.send_text(text)
            assert ws.receive_json()["code"] == "invalid_message"
        ws.send_json(envelope(bob, bob_device))
        assert ws.receive_json()["type"] == "message"


def test_plaintext_downgrade_rejected(make_account):
    alice, bob, carol = make_account(), make_account(), make_account()
    alice_device = alice.register_device()
    bob.register_device()
    plaintext = {"recipient_id": carol.id, "ciphertext": "hello"}
    with alice.ws(alice_device["id"]) as ws:
        assert error_code(ws, plaintext) == "downgrade_rejected"
        assert error_code(ws, {"v": 1, "type": "message", "data": {**plaintext, "version": 1}}) == "downgrade_rejected"
    with alice.ws() as ws:
        assert error_code(ws, plaintext) == "downgrade_rejected"
    with carol.ws() as ws:
        assert error_code(ws, {"recipient_id": bob.id, "ciphertext": "hello"}) == "downgrade_rejected"
        smuggled = {"recipient_id": bob.id, "ciphertext": "hello", "session_id": new_session_id()}
        assert error_code(ws, smuggled) == "invalid_message"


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
    session = new_session_id()
    with alice.ws(alice_device["id"]) as ws:
        ws.send_json(envelope(bob, bob_device, sequence=5, session_id=session))
        ws.receive_json()
        assert error_code(ws, envelope(bob, bob_device, sequence=5, session_id=session)) == "duplicate_sequence"
        ws.send_json(envelope(bob, bob_device, sequence=6, session_id=session))
        assert ws.receive_json()["type"] == "message"
        ws.send_json(envelope(bob, bob_device, sequence=5))
        assert ws.receive_json()["type"] == "message"


def test_identical_resend_is_idempotent(make_account, client):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    message = envelope(bob, bob_device, sequence=9)
    with bob.ws(bob_device["id"]) as bob_ws, alice.ws(alice_device["id"]) as alice_ws:
        alice_ws.send_json(message)
        first = alice_ws.receive_json()
        assert bob_ws.receive_json()["data"]["id"] == first["data"]["id"]
        alice_ws.send_json(message)
        again = alice_ws.receive_json()
        assert again == first
        alice_ws.send_json(envelope(bob, bob_device, sequence=10))
        assert bob_ws.receive_json()["data"]["sequence"] == 10
    history = client.get(f"/messages?peer_id={bob.id}", headers=alice.headers).json()
    assert [m["sequence"] for m in history] == [9, 10]
    session = message["data"]["session_id"]
    by_session = client.get(f"/messages?peer_id={bob.id}&session_id={session}", headers=alice.headers).json()
    assert [m["sequence"] for m in by_session] == [9]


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


def assert_nothing_queued(ws):
    """以一個必定失敗的 frame 作為分界，確認之前沒有其他待收的 frame。"""
    ws.send_text("sync")
    assert ws.receive_json()["code"] == "invalid_message"


def test_echo_only_to_sending_device(make_account):
    alice, bob = make_account(), make_account()
    alice_phone, alice_pc = alice.register_device("phone"), alice.register_device("pc")
    bob_device = bob.register_device()
    with alice.ws(alice_phone["id"]) as phone_ws, alice.ws(alice_pc["id"]) as pc_ws, bob.ws(bob_device["id"]):
        message = envelope(bob, bob_device)
        phone_ws.send_json(message)
        assert phone_ws.receive_json()["type"] == "message"
        assert_nothing_queued(pc_ws)


def test_message_between_own_devices(make_account):
    alice = make_account()
    phone, pc = alice.register_device("phone"), alice.register_device("pc")
    with alice.ws(phone["id"]) as phone_ws, alice.ws(pc["id"]) as pc_ws:
        phone_ws.send_json(envelope(alice, pc))
        received = pc_ws.receive_json()
        assert phone_ws.receive_json() == received
        assert_nothing_queued(phone_ws)
        assert_nothing_queued(pc_ws)


def test_resend_delivers_message_stored_while_offline(make_account):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    message = envelope(bob, bob_device)
    with alice.ws(alice_device["id"]) as alice_ws:
        alice_ws.send_json(message)
        first = alice_ws.receive_json()
        with bob.ws(bob_device["id"]) as bob_ws:
            alice_ws.send_json(message)
            assert alice_ws.receive_json() == first
            assert bob_ws.receive_json() == first
            alice_ws.send_json(message)
            assert alice_ws.receive_json() == first
            assert_nothing_queued(bob_ws)


def test_binary_and_deeply_nested_frames_keep_connection(make_account):
    alice = make_account()
    with alice.ws() as ws:
        ws.send_bytes(b"{}")
        assert ws.receive_json()["code"] == "invalid_message"
        ws.send_text("[" * 100000)
        assert ws.receive_json()["code"] == "invalid_message"
        assert_nothing_queued(ws)


def test_server_failure_returns_error_and_keeps_connection(make_account, monkeypatch):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()

    def fail(*_args):
        raise OperationalError("INSERT", {}, Exception("database unavailable"))

    with alice.ws(alice_device["id"]) as ws:
        message = envelope(bob, bob_device)
        with monkeypatch.context() as patch:
            patch.setattr("app.api.messages._store_message", fail)
            assert error_code(ws, message) == "server_error"
        ws.send_json(message)
        assert ws.receive_json()["type"] == "message"


def reference(frame: dict) -> dict:
    return {name: frame["data"][name] for name in ("recipient_device_id", "session_id", "sequence")}


def test_rejected_messages_name_the_message(make_account, client):
    alice, bob = make_account(), make_account()
    sender, revoked, active = alice.register_device(), bob.register_device("old"), bob.register_device("new")
    client.delete(f"/devices/{revoked['id']}", headers=bob.headers)
    accepted = envelope(bob, active, sequence=2**64 - 1)
    conflict = envelope(bob, active, sequence=2**64 - 1, session_id=accepted["data"]["session_id"])
    with alice.ws(sender["id"]) as ws:
        ws.send_json(accepted)
        assert ws.receive_json()["type"] == "message"
        for frame, code in ((envelope(bob, revoked, sequence=7), "device_revoked"), (conflict, "duplicate_sequence")):
            ws.send_json(frame)
            error = ws.receive_json()
            assert (error["code"], error["ref"]) == (code, reference(frame))


def test_server_failure_names_the_message(make_account, monkeypatch):
    alice, bob = make_account(), make_account()
    sender, recipient = alice.register_device(), bob.register_device()

    def fail(*_args):
        raise RuntimeError("database unavailable")

    monkeypatch.setattr("app.api.messages._store_message", fail)
    frame = envelope(bob, recipient)
    with alice.ws(sender["id"]) as ws:
        ws.send_json(frame)
        error = ws.receive_json()
    assert (error["code"], error["ref"]) == ("server_error", reference(frame))


def test_other_errors_have_no_reference(make_account):
    alice, bob = make_account(), make_account()
    sender, recipient = alice.register_device(), bob.register_device()
    plaintext = {"v": 1, "type": "message", "data": {"recipient_id": bob.id, "ciphertext": "hello"}}
    offline = key_exchange(bob, recipient, handshake("init", new_session_id(), alice, sender, bob, recipient))
    with alice.ws(sender["id"]) as ws:
        for frame, code in (
            (envelope(bob, recipient, sequence=0), "invalid_message"),
            (plaintext, "downgrade_rejected"),
            (offline, "device_offline"),
        ):
            ws.send_json(frame)
            error = ws.receive_json()
            assert error["code"] == code and "ref" not in error
