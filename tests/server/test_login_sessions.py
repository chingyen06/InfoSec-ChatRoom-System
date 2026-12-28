import time
import uuid
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from sqlalchemy import update
from starlette.websockets import WebSocketDisconnect

from app import login_expiry
from app.auth import token_service
from app.database import database
from app.models import LoginSession
from app.security import TokenClaims
from app.sessions import LoginSessionService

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
        websocket.receive_json()
        assert revoke(client, login.phone, login.laptop.token) == 200
        assert closed_with(websocket) == 4401
    with database.session_factory() as session:
        claims = token_service.decode(login.unbound)
        assert LoginSessionService(session).bind_device(claims, uuid.UUID(login.laptop.id)) is False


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


def closed_with(websocket) -> int:
    with pytest.raises(WebSocketDisconnect) as closed:
        websocket.receive_json()
    return closed.value.code


def test_revocation_closes_other_devices_opened_with_the_same_login(client, login):
    """以手機的 token 加入並連線的裝置，不可在手機撤銷後繼續收發。"""
    added = login.account.register_device("added")
    with login.laptop.online() as laptop, login.phone.online() as phone:
        with login.account.ws_raw(added["id"], token=login.phone.token) as websocket:
            login.account.authenticate(websocket, added["id"])
            with login.account.ws_raw(None, token=login.unbound) as unbound:
                assert revoke(client, login.phone, login.laptop.token) == 200
                assert closed_with(unbound) == 4401
            assert closed_with(websocket) == 4401
        assert closed_with(phone) == 4403
        laptop.send_json({"v": 1, "type": "unknown", "data": {}})
        assert laptop.receive_json()["type"] == "error"


def refresh(client, token: str):
    return client.post("/login/refresh", headers={"Authorization": f"Bearer {token}"})


def set_times(token: str, *, created: timedelta, expires: timedelta) -> None:
    now = datetime.now(timezone.utc)
    with database.engine.begin() as connection:
        connection.execute(
            update(LoginSession)
            .where(LoginSession.id == token_service.decode(token).session_id)
            .values(created_at=now + created, expires_at=now + expires)
        )


def test_login_reports_its_lifetime(client, make_account):
    account = make_account()
    body = client.post("/login", json={"username": account.username, "password": "password123"}).json()
    assert 3590 <= body["expires_in"] <= 3600


def test_connected_device_extends_the_same_login(client, login):
    set_times(login.phone.token, created=timedelta(minutes=-50), expires=timedelta(minutes=10))
    with login.phone.online():
        response = refresh(client, login.phone.token)
    assert response.status_code == 200 and 3590 <= response.json()["expires_in"] <= 3600
    renewed = response.json()["access_token"]
    assert token_service.decode(renewed) == token_service.decode(login.phone.token)
    assert status(client, renewed) == 200
    assert revoke(client, login.phone, login.laptop.token) == 200
    assert (status(client, renewed), status(client, login.phone.token)) == (401, 401)


def test_token_without_a_connected_device_cannot_be_extended(client, login):
    assert refresh(client, login.phone.token).status_code == 403
    assert refresh(client, login.unbound).status_code == 403
    with login.account.ws_raw(login.phone.id, token=login.phone.token) as websocket:
        websocket.receive_json()
        assert refresh(client, login.phone.token).status_code == 403
    with login.laptop.online():
        assert refresh(client, login.phone.token).status_code == 403


def test_extension_stops_at_the_total_limit(client, login):
    with login.phone.online():
        set_times(login.phone.token, created=timedelta(minutes=-700), expires=timedelta(minutes=5))
        assert 1190 <= refresh(client, login.phone.token).json()["expires_in"] <= 1200
        assert 1190 <= refresh(client, login.phone.token).json()["expires_in"] <= 1200
        set_times(login.phone.token, created=timedelta(minutes=-721), expires=timedelta(minutes=5))
        assert refresh(client, login.phone.token).json()["expires_in"] <= 300
        set_times(login.phone.token, created=timedelta(minutes=-60), expires=timedelta(seconds=-1))
        assert refresh(client, login.phone.token).status_code == 401


def test_recovery_identity_survives_a_token_extension(client, login):
    set_times(login.phone.token, created=timedelta(minutes=-50), expires=timedelta(minutes=10))
    with login.phone.online():
        renewed = refresh(client, login.phone.token).json()["access_token"]
        missing = f"/recovery/transfers/{uuid.uuid4()}"
        for token in (renewed, login.phone.token):
            assert client.get(missing, headers={"Authorization": f"Bearer {token}"}).status_code == 404


def test_open_connections_close_when_the_login_expires(client, login):
    set_times(login.phone.token, created=timedelta(minutes=-60), expires=timedelta(seconds=1))
    with login.laptop.online() as laptop, login.phone.online() as phone:
        with login.account.ws_raw(login.phone.id, token=login.phone.token) as pending:
            assert pending.receive_json()["type"] == "auth_challenge"
            assert closed_with(pending) == 4401
        assert closed_with(phone) == 4401
        laptop.send_json({"v": 1, "type": "unknown", "data": {}})
        assert laptop.receive_json()["type"] == "error"


def test_extended_login_keeps_the_connection_open(client, login):
    set_times(login.phone.token, created=timedelta(minutes=-50), expires=timedelta(seconds=1))
    with login.phone.online() as phone:
        assert refresh(client, login.phone.token).status_code == 200
        time.sleep(1.5)
        phone.send_json({"v": 1, "type": "unknown", "data": {}})
        assert phone.receive_json()["type"] == "error"


def test_expiry_check_retries_after_a_database_failure(client, login, monkeypatch):
    check, failures = login_expiry._remaining_seconds, []

    def flaky(claims):
        if not failures:
            failures.append(claims)
            raise RuntimeError("database unavailable")
        return check(claims)

    monkeypatch.setattr(login_expiry, "_remaining_seconds", flaky)
    monkeypatch.setattr(login_expiry.LoginExpiryWatcher, "RETRY_SECONDS", 0.1)
    set_times(login.phone.token, created=timedelta(minutes=-60), expires=timedelta(seconds=1))
    with login.phone.online() as phone:
        assert closed_with(phone) == 4401
    assert failures
