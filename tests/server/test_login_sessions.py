import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import update
from starlette.websockets import WebSocketDisconnect

from app.auth import token_service
from app.database import database
from app.models import LoginSession
from app.security import TokenClaims

from .conftest import sign_auth
from .recovery_fixtures import enroll


@pytest.fixture
def login(client, make_account):
    """同帳號的手機、筆電各自登入並完成裝置認證，另有一個從未認證裝置的登入。"""
    account = make_account()
    phone, laptop = enroll(account, "phone"), enroll(account, "laptop")
    for device in (phone, laptop):
        with device.online():
            pass
    unbound = client.post("/login", json={"username": account.username, "password": "password123"}).json()
    return SimpleNamespace(account=account, phone=phone, laptop=laptop, unbound=unbound["access_token"])


def status(client, token: str) -> int:
    return client.get("/devices", headers={"Authorization": f"Bearer {token}"}).status_code


def revoke(client, device, token: str) -> int:
    return client.delete(f"/devices/{device.id}", headers={"Authorization": f"Bearer {token}"}).status_code


def close_code(account, device_id: str | None, token: str) -> int:
    with pytest.raises(WebSocketDisconnect) as closed:
        with account.ws_raw(device_id, token=token):
            pass
    return closed.value.code


def test_revoked_device_token_stops_working_immediately(client, login):
    assert status(client, login.phone.token) == 200
    assert revoke(client, login.phone, login.laptop.token) == 200
    assert status(client, login.phone.token) == 401
    body = {"name": "new", "x25519_public_key": "", "ed25519_public_key": ""}
    headers = {"Authorization": f"Bearer {login.phone.token}"}
    assert client.post("/devices", json=body, headers=headers).status_code == 401
    assert close_code(login.account, None, login.phone.token) == 4401
    assert close_code(login.account, login.laptop.id, login.phone.token) == 4401
    assert close_code(login.account, login.phone.id, login.phone.token) == 4403


def test_other_device_and_caller_stay_logged_in(client, login):
    assert revoke(client, login.phone, login.account.token) == 200
    assert status(client, login.laptop.token) == 200
    assert status(client, login.account.token) == 200
    with login.laptop.online():
        pass


def test_unbound_logins_are_revoked_with_the_device(client, login):
    assert revoke(client, login.phone, login.laptop.token) == 200
    assert status(client, login.unbound) == 401


def test_device_revoking_itself_is_logged_out(client, login):
    assert revoke(client, login.phone, login.phone.token) == 200
    assert status(client, login.phone.token) == 401
    assert status(client, login.laptop.token) == 200


def test_login_that_switched_devices_is_revoked_with_either(client, login):
    with login.account.ws_raw(login.laptop.id, token=login.phone.token) as websocket:
        login.account.authenticate(websocket, login.laptop.id)
    assert revoke(client, login.phone, login.laptop.token) == 200
    assert status(client, login.phone.token) == 401


def test_revocation_does_not_affect_other_accounts(client, login, make_account):
    stranger = make_account()
    assert revoke(client, login.phone, login.laptop.token) == 200
    assert status(client, stranger.token) == 200


def test_login_revoked_during_authentication_cannot_finish(client, login):
    with login.account.ws_raw(login.laptop.id, token=login.unbound) as websocket:
        challenge = websocket.receive_json()
        assert revoke(client, login.phone, login.laptop.token) == 200
        proof = {
            "challenge_id": challenge["data"]["challenge_id"],
            "signature": sign_auth(login.laptop.key, challenge["data"]),
        }
        websocket.send_json({"v": 1, "type": "auth_proof", "data": proof})
        assert websocket.receive_json()["code"] == "auth_failed"


def test_signed_token_without_login_record_is_rejected(client, login):
    expires = datetime.now(timezone.utc) + timedelta(minutes=5)
    claims = TokenClaims(uuid.UUID(login.account.id), uuid.uuid4())
    assert status(client, token_service.create(claims, expires)) == 401


def test_expired_logins_are_purged(client, login):
    session_id = token_service.decode(login.unbound).session_id
    with database.engine.begin() as connection:
        expired = datetime.now(timezone.utc) - timedelta(seconds=1)
        connection.execute(update(LoginSession).where(LoginSession.id == session_id).values(expires_at=expired))
    assert status(client, login.unbound) == 401
    client.post("/login", json={"username": login.account.username, "password": "password123"})
    with database.session_factory() as session:
        assert session.get(LoginSession, session_id) is None
