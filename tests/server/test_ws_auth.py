import asyncio
import base64
import uuid
from datetime import timedelta

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from starlette.websockets import WebSocketDisconnect, WebSocketState

from app import connection_auth
from app.api.messages import ConnectionHandler
from app.connections import ConnectionManager
from app.database import database
from app.device_auth import utc_now
from app.models import DeviceChallenge

from .conftest import b64, confirmation, envelope, handshake, key_exchange, sign_auth


def proof(challenge: dict, signature: str, **overrides) -> dict:
    data = {"challenge_id": challenge["data"]["challenge_id"], "signature": signature}
    data.update(overrides)
    return {"v": 1, "type": "auth_proof", "data": data}


def valid_proof(account, device, challenge: dict) -> dict:
    return proof(challenge, sign_auth(account.private_keys[device["id"]], challenge["data"]))


def expect_error_then_close(ws, code: str, close_code: int = 4401) -> None:
    frame = ws.receive_json()
    assert frame["type"] == "error" and frame["code"] == code, frame
    with pytest.raises(WebSocketDisconnect) as closed:
        ws.receive_json()
    assert closed.value.code == close_code


# ---- M1-04：Challenge-Response 流程 ----


def test_challenge_frame_and_successful_authentication(make_account):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        challenge = ws.receive_json()
        assert challenge["v"] == 1 and challenge["type"] == "auth_challenge"
        data = challenge["data"]
        assert set(data) == {
            "version", "purpose", "server_id", "account_id", "device_id", "connection_id",
            "challenge_id", "challenge", "issued_at", "expires_at",
        }
        assert (data["version"], data["purpose"]) == (2, "device_auth")
        assert (data["account_id"], data["device_id"]) == (alice.id, device["id"])
        assert len(base64.b64decode(data["challenge"], validate=True)) == 32
        assert data["expires_at"] - data["issued_at"] == 60
        assert uuid.UUID(data["connection_id"]).version == 4
        ws.send_json(valid_proof(alice, device, challenge))
        ok = ws.receive_json()
        assert ok["type"] == "auth_ok"
        assert ok["data"] == {"device_id": device["id"], "connection_id": data["connection_id"]}


def test_every_connection_gets_a_fresh_challenge_and_must_reauthenticate(make_account):
    alice = make_account()
    device = alice.register_device()
    seen = []
    for _ in range(2):
        with alice.ws_raw(device["id"]) as ws:
            challenge = ws.receive_json()
            seen.append(challenge["data"])
            ws.send_json(valid_proof(alice, device, challenge))
            assert ws.receive_json()["type"] == "auth_ok"
    assert seen[0]["challenge"] != seen[1]["challenge"]
    assert seen[0]["challenge_id"] != seen[1]["challenge_id"]
    assert seen[0]["connection_id"] != seen[1]["connection_id"]


@pytest.mark.parametrize(
    "frame",
    [
        lambda a, d, c: {"recipient_id": a.id, "ciphertext": "hello", "nonce": None},
        lambda a, d, c: envelope(a, d),
        lambda a, d, c: key_exchange(a, d, handshake("init", str(uuid.uuid4()), a, d, a, d)),
        lambda a, d, c: {"v": 1, "type": "auth_ok", "data": {}},
    ],
)
def test_unauthenticated_device_cannot_send_anything(make_account, client, frame):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    with alice.ws_raw(alice_device["id"]) as ws:
        challenge = ws.receive_json()
        ws.send_json(frame(bob, bob_device, challenge))
        expect_error_then_close(ws, "auth_required")
    assert client.get(f"/messages?peer_id={bob.id}", headers=alice.headers).json() == []


def test_malformed_first_frame_is_rejected(make_account):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        ws.receive_json()
        ws.send_text("{not json")
        expect_error_then_close(ws, "invalid_message")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p["data"].update(device_id=str(uuid.uuid4())),
        lambda p: p["data"].update(connection_id=str(uuid.uuid4())),
        lambda p: p["data"].update(account_id=str(uuid.uuid4())),
        lambda p: p["data"].update(signature=b64(63)),
        lambda p: p["data"].update(challenge_id="not-a-uuid"),
        lambda p: p["data"].pop("signature"),
        lambda p: p.update(v=2),
    ],
)
def test_proof_frame_cannot_override_bindings_or_break_schema(make_account, mutate):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        message = valid_proof(alice, device, ws.receive_json())
        mutate(message)
        ws.send_json(message)
        expect_error_then_close(ws, "invalid_message")


def test_pending_connection_receives_nothing_until_authenticated(make_account):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    with alice.ws(alice_device["id"]) as alice_ws, bob.ws_raw(bob_device["id"]) as bob_ws:
        challenge = bob_ws.receive_json()
        alice_ws.send_json(envelope(bob, bob_device))
        assert alice_ws.receive_json()["type"] == "message"  # Server 已處理完才繼續
        bob_ws.send_json(valid_proof(bob, bob_device, challenge))
        assert bob_ws.receive_json()["type"] == "auth_ok"  # 認證前的訊息不會補送進這條連線


# ---- M1-07：錯誤簽章、竄改、重放、跨連線 ----


def test_wrong_signature_is_rejected_and_connection_closed(make_account):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        challenge = ws.receive_json()
        ws.send_json(proof(challenge, b64(64)))
        expect_error_then_close(ws, "auth_failed")


def test_signature_by_unregistered_key_is_rejected(make_account):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        challenge = ws.receive_json()
        ws.send_json(proof(challenge, sign_auth(Ed25519PrivateKey.generate(), challenge["data"])))
        expect_error_then_close(ws, "auth_failed")


def test_signature_by_another_device_of_the_same_account_is_rejected(make_account):
    alice = make_account()
    phone, laptop = alice.register_device("phone"), alice.register_device("laptop")
    with alice.ws_raw(phone["id"]) as ws:
        challenge = ws.receive_json()
        ws.send_json(proof(challenge, sign_auth(alice.private_keys[laptop["id"]], challenge["data"])))
        expect_error_then_close(ws, "auth_failed")


def test_tampered_challenge_data_is_rejected(make_account):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        challenge = ws.receive_json()
        forged = {**challenge["data"], "expires_at": challenge["data"]["expires_at"] + 3600}
        ws.send_json(proof(challenge, sign_auth(alice.private_keys[device["id"]], forged)))
        expect_error_then_close(ws, "auth_failed")


def test_unknown_challenge_id_is_rejected(make_account):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        challenge = ws.receive_json()
        message = valid_proof(alice, device, challenge)
        message["data"]["challenge_id"] = str(uuid.uuid4())
        ws.send_json(message)
        expect_error_then_close(ws, "auth_failed")


def test_proof_replayed_on_a_new_connection_is_rejected(make_account):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as first:
        challenge = first.receive_json()
        captured = valid_proof(alice, device, challenge)
        first.send_json(captured)
        assert first.receive_json()["type"] == "auth_ok"
    with alice.ws_raw(device["id"]) as second:
        second.receive_json()
        second.send_json(captured)
        expect_error_then_close(second, "auth_failed")


def test_proof_cannot_be_reused_after_success_on_the_same_connection(make_account):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        captured = valid_proof(alice, device, ws.receive_json())
        ws.send_json(captured)
        assert ws.receive_json()["type"] == "auth_ok"
        ws.send_json(captured)
        frame = ws.receive_json()
        assert frame["type"] == "error" and frame["code"] == "invalid_message"


def test_proof_for_another_connections_challenge_is_rejected_without_burning_it(make_account):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as victim, alice.ws_raw(device["id"]) as attacker:
        victim_challenge = victim.receive_json()
        attacker.receive_json()
        # 即使簽章對該 Challenge 完全正確，換一條連線送出仍被拒絕。
        attacker.send_json(valid_proof(alice, device, victim_challenge))
        expect_error_then_close(attacker, "auth_failed")
        victim.send_json(valid_proof(alice, device, victim_challenge))
        assert victim.receive_json()["type"] == "auth_ok"


def test_proof_across_accounts_is_rejected(make_account):
    alice, mallory = make_account(), make_account()
    alice_device, mallory_device = alice.register_device(), mallory.register_device()
    with alice.ws_raw(alice_device["id"]) as victim, mallory.ws_raw(mallory_device["id"]) as attacker:
        victim_challenge = victim.receive_json()
        attacker.receive_json()
        stolen = proof(victim_challenge, sign_auth(mallory.private_keys[mallory_device["id"]], victim_challenge["data"]))
        attacker.send_json(stolen)
        expect_error_then_close(attacker, "auth_failed")


def test_cannot_open_another_accounts_device(make_account):
    alice, mallory = make_account(), make_account()
    device = alice.register_device()
    with pytest.raises(WebSocketDisconnect) as closed:
        with mallory.ws_raw(device["id"]):
            pass
    assert closed.value.code == 4403


def test_expired_challenge_is_rejected(make_account, monkeypatch):
    alice = make_account()
    device = alice.register_device()
    offset = [0]
    monkeypatch.setattr(connection_auth, "clock", lambda: utc_now() + timedelta(seconds=offset[0]))
    with alice.ws_raw(device["id"]) as ws:
        message = valid_proof(alice, device, ws.receive_json())
        offset[0] = 61
        ws.send_json(message)
        expect_error_then_close(ws, "challenge_expired")


def test_silent_client_is_disconnected_after_the_challenge_expires(make_account, monkeypatch):
    alice = make_account()
    device = alice.register_device()
    monkeypatch.setattr(connection_auth.settings, "device_challenge_ttl_seconds", 1)
    monkeypatch.setattr(connection_auth, "RESPONSE_GRACE_SECONDS", 0.2)
    with alice.ws_raw(device["id"]) as ws:
        ws.receive_json()
        expect_error_then_close(ws, "challenge_expired")


def test_encrypted_frames_cannot_be_sent_over_a_plaintext_connection(make_account):
    """沒帶 device_id 的連線不能繞過裝置認證去送加密封包或金鑰協商，也不能降級為明文。"""
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    with alice.ws_raw() as ws:
        ws.send_json(envelope(bob, bob_device))
        assert ws.receive_json()["code"] == "device_required"
        session_id = str(uuid.uuid4())
        ws.send_json(key_exchange(bob, bob_device, handshake("init", session_id, alice, alice_device, bob, bob_device)))
        assert ws.receive_json()["code"] == "device_required"
        ws.send_json({"recipient_id": bob.id, "ciphertext": "plain", "nonce": None})
        assert ws.receive_json()["code"] == "downgrade_rejected"


def test_failed_attempt_does_not_authenticate_a_later_connection(make_account):
    alice, bob = make_account(), make_account()
    alice_device, bob_device = alice.register_device(), bob.register_device()
    with alice.ws_raw(alice_device["id"]) as bad:
        bad.receive_json()
        bad.send_json(proof({"data": {"challenge_id": str(uuid.uuid4())}}, b64(64)))
        expect_error_then_close(bad, "auth_failed")
    with alice.ws_raw(alice_device["id"]) as ws:
        ws.receive_json()
        ws.send_json(envelope(bob, bob_device))
        expect_error_then_close(ws, "auth_required")


# ---- M1-05：裝置撤銷 ----


def test_revoking_a_device_closes_its_unauthenticated_connection(make_account, client):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        challenge = ws.receive_json()
        assert client.delete(f"/devices/{device['id']}", headers=alice.headers).status_code == 200
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 4403
    assert challenge["type"] == "auth_challenge"


def test_revocation_invalidates_outstanding_challenges(make_account, client):
    alice = make_account()
    device = alice.register_device()
    with alice.ws_raw(device["id"]) as ws:
        challenge = ws.receive_json()
        client.delete(f"/devices/{device['id']}", headers=alice.headers)
        with pytest.raises(WebSocketDisconnect):
            ws.receive_json()
    with database.session_factory() as session:
        row = session.get(DeviceChallenge, uuid.UUID(challenge["data"]["challenge_id"]))
        assert row.used_at is not None


def test_revoked_device_cannot_obtain_a_challenge_or_reconnect(make_account, client):
    alice = make_account()
    device = alice.register_device()
    client.delete(f"/devices/{device['id']}", headers=alice.headers)
    with pytest.raises(WebSocketDisconnect) as closed:
        with alice.ws_raw(device["id"]):
            pass
    assert closed.value.code == 4403


def test_revocation_closes_authenticated_connection_and_blocks_reauthentication(make_account, client):
    alice = make_account()
    device = alice.register_device()
    with alice.ws(device["id"]) as ws:
        client.delete(f"/devices/{device['id']}", headers=alice.headers)
        with pytest.raises(WebSocketDisconnect) as closed:
            ws.receive_json()
        assert closed.value.code == 4403
    with pytest.raises(WebSocketDisconnect):
        with alice.ws(device["id"]):
            pass


def test_revoking_one_device_does_not_affect_another_devices_authentication(make_account, client):
    alice = make_account()
    phone, laptop = alice.register_device("phone"), alice.register_device("laptop")
    with alice.ws(laptop["id"]) as ws:
        client.delete(f"/devices/{phone['id']}", headers=alice.headers)
        ws.send_json({"garbage": True})
        assert ws.receive_json()["code"] == "invalid_message"  # 連線仍然有效
    with alice.ws(laptop["id"]):
        pass


# ---- ConnectionManager 單元測試 ----


class FakeWebSocket:
    def __init__(self):
        self.sent, self.closed = [], None

    async def send_json(self, payload):
        self.sent.append(payload)

    async def close(self, code=1000):
        self.closed = code


def test_manager_never_delivers_to_pending_connections():
    async def scenario():
        manager, user, device = ConnectionManager(), uuid.uuid4(), uuid.uuid4()
        pending, other = FakeWebSocket(), FakeWebSocket()
        manager.add_pending(user, pending, device)
        manager.add(user, other, device)
        assert await manager.send_to_user(user, {"x": 1}, device) == 1
        assert pending.sent == [] and other.sent == [{"x": 1}]
        assert manager.authenticate(user, pending) is True
        assert await manager.send_to_user(user, {"x": 2}, device) == 2

    asyncio.run(scenario())


def test_manager_authenticate_fails_after_removal_or_for_wrong_user():
    manager, user, device = ConnectionManager(), uuid.uuid4(), uuid.uuid4()
    removed, stolen = FakeWebSocket(), FakeWebSocket()
    manager.add_pending(user, removed, device)
    manager.remove(user, removed)
    assert manager.authenticate(user, removed) is False
    manager.add_pending(user, stolen, device)
    assert manager.authenticate(uuid.uuid4(), stolen) is False


def test_manager_close_device_closes_pending_and_authenticated_connections():
    async def scenario():
        manager, user, device = ConnectionManager(), uuid.uuid4(), uuid.uuid4()
        pending, active, unrelated = FakeWebSocket(), FakeWebSocket(), FakeWebSocket()
        manager.add_pending(user, pending, device)
        manager.add(user, active, device)
        manager.add(user, unrelated, uuid.uuid4())
        await manager.close_device(device)
        assert (pending.closed, active.closed, unrelated.closed) == (4403, 4403, None)
        assert manager.authenticate(user, pending) is False

    asyncio.run(scenario())


def test_manager_close_logins_stops_every_connection_before_waiting():
    async def scenario():
        manager, user, ended, kept = ConnectionManager(), uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        release = asyncio.Event()

        class Unresponsive(FakeWebSocket):
            async def close(self, code=1000):
                await release.wait()
                self.closed = code

        slow, pending, other, unrelated = Unresponsive(), FakeWebSocket(), FakeWebSocket(), FakeWebSocket()
        device = uuid.uuid4()
        manager.add(user, slow, device, ended)
        manager.add_pending(user, pending, uuid.uuid4(), ended)
        manager.add(user, other, None, ended)
        manager.add(user, unrelated, uuid.uuid4(), kept)
        closing = asyncio.create_task(manager.close_logins({ended}))
        await asyncio.sleep(0.01)
        assert (slow.closed, pending.closed, other.closed, unrelated.closed) == (None, 4401, 4401, None)
        assert await manager.send_to_user(user, {"x": 1}, device) == 0
        assert manager.authenticate(user, pending) is False
        release.set()
        await closing
        assert slow.closed == 4401

    asyncio.run(scenario())


def test_frame_received_after_the_server_closed_is_not_processed(monkeypatch):
    class Closing:
        application_state = WebSocketState.CONNECTED

        async def receive(self):
            self.application_state = WebSocketState.DISCONNECTED  # 等待期間由撤銷流程關閉
            return {"type": "websocket.receive", "text": "{}"}

    handled = []

    async def handle(self, raw_text):
        handled.append(raw_text)

    monkeypatch.setattr(ConnectionHandler, "handle", handle)
    asyncio.run(ConnectionHandler(Closing(), uuid.uuid4(), uuid.uuid4()).serve())
    assert handled == []
