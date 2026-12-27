import json
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError

from app.api import recovery
from app.config import settings
from app.connections import ConnectionManager
from app.database import database
from app.device_auth import utc_now
from app.models import RecoveryCancellation, RecoveryTransfer
from app.rate_limit import RateLimiter
from app.recovery_transfers import RecoveryCleaner
from tests.server.conftest import non_canonical_base64
from tests.server.recovery_fixtures import SignedDelivery, b64encode, canonical, enroll

MIB = 1024 * 1024


@pytest.fixture
def devices(make_account):
    """同帳號的來源 B2、目標 B3 與第三台裝置，全部在線。"""
    account = make_account()
    source, target, third = (enroll(account, name) for name in ("source", "target", "third"))
    with source.online() as source_ws, target.online() as target_ws, third.online():
        yield SimpleNamespace(
            account=account, source=source, target=target, third=third, source_ws=source_ws, target_ws=target_ws
        )


@pytest.fixture
def uploaded(devices):
    delivery = SignedDelivery(devices.source, devices.target)
    response = devices.source.post(delivery)
    assert response.status_code == 200, response.text
    return delivery


def stored(grant_id: str) -> SimpleNamespace | None:
    with database.engine.connect() as connection:
        columns = RecoveryTransfer.__table__
        row = connection.execute(select(columns).where(columns.c.grant_id == uuid.UUID(grant_id))).one_or_none()
        return row and SimpleNamespace(**row._mapping)


def shift_expiry(grant_id: str, seconds: int) -> None:
    with database.engine.begin() as connection:
        connection.execute(
            update(RecoveryTransfer)
            .where(RecoveryTransfer.grant_id == uuid.UUID(grant_id))
            .values(expires_at=utc_now() + timedelta(seconds=seconds))
        )


def assert_notice(websocket, code: str, grant_id: str) -> None:
    assert websocket.receive_json() == {"v": 1, "type": "error", "code": code, "detail": grant_id}


def test_upload_then_download_returns_identical_bytes(devices):
    delivery = SignedDelivery(devices.source, devices.target)
    response = devices.source.post(delivery)
    assert (response.status_code, response.json()) == (200, {"ref": delivery.ref})
    for _ in range(2):
        downloaded = devices.target.get(delivery.grant_id)
        assert (downloaded.status_code, downloaded.json()) == (200, delivery.body())
        assert downloaded.headers["cache-control"] == "no-store"


def test_archive_key_delivery_is_accepted(devices):
    delivery = SignedDelivery(devices.source, devices.target, archive_keys=["ab" * 16])
    assert devices.source.post(delivery).status_code == 200


@pytest.mark.parametrize("role", ["source", "target"])
def test_cancel_clears_content_and_notifies_both(devices, uploaded, role):
    caller = getattr(devices, role)
    response = caller.delete(uploaded.grant_id)
    assert (response.status_code, response.content) == (204, b"")
    assert_notice(devices.source_ws, "recovery_cancelled", uploaded.grant_id)
    assert_notice(devices.target_ws, "recovery_cancelled", uploaded.grant_id)
    row = stored(uploaded.grant_id)
    assert (row.status, row.grant, row.packet, row.snapshot) == ("cancelled", None, None, None)
    assert caller.delete(uploaded.grant_id).status_code == 204
    assert devices.target.get(uploaded.grant_id).status_code == 410
    assert devices.source.post(uploaded).status_code == 410


@pytest.mark.parametrize("role", ["source", "target"])
def test_cancel_before_upload_blocks_later_upload(devices, role):
    delivery = SignedDelivery(devices.source, devices.target)
    for _ in range(2):
        assert getattr(devices, role).delete(delivery.grant_id).status_code == 204
    assert devices.source.post(delivery).status_code == 410
    assert stored(delivery.grant_id) is None


def test_unrelated_device_cannot_block_upload_by_cancelling_first(devices):
    delivery = SignedDelivery(devices.source, devices.target)
    assert devices.third.delete(delivery.grant_id).status_code == 204
    assert devices.source.post(delivery).status_code == 200


def test_unknown_grant_is_not_found(devices):
    assert devices.target.get(str(uuid.uuid4())).status_code == 404


@pytest.mark.parametrize("grant_id", ["not-a-uuid", str(uuid.uuid1()), str(uuid.uuid4()).upper()])
def test_grant_id_must_be_canonical_uuid4(devices, grant_id):
    assert devices.target.get(grant_id).status_code == 422


def test_third_device_is_forbidden(devices, uploaded):
    assert devices.third.get(uploaded.grant_id).status_code == 403
    assert devices.third.delete(uploaded.grant_id).status_code == 403
    assert devices.third.post(uploaded).status_code == 403
    assert devices.third.post(SignedDelivery(devices.source, devices.target)).status_code == 403
    assert stored(uploaded.grant_id).status == "active"


def test_source_cannot_download_and_target_cannot_upload(devices, uploaded):
    assert devices.source.get(uploaded.grant_id).status_code == 403
    assert devices.target.post(uploaded).status_code == 403
    assert devices.target.post(SignedDelivery(devices.source, devices.target)).status_code == 403


def test_other_account_is_forbidden(devices, uploaded, make_account):
    stranger = enroll(make_account(), "stranger")
    with stranger.online():
        assert stranger.get(uploaded.grant_id).status_code == 403
        assert stranger.delete(uploaded.grant_id).status_code == 403
        assert stranger.post(uploaded).status_code == 403
        foreign_target = SignedDelivery(devices.source, stranger)
        assert devices.source.post(foreign_target).status_code == 403
        foreign_scope = SignedDelivery(stranger, devices.target)
        assert stranger.post(foreign_scope).status_code == 403
    assert stored(uploaded.grant_id).status == "active"


def test_missing_or_invalid_token_is_rejected(client, uploaded):
    path = f"/recovery/transfers/{uploaded.grant_id}"
    assert client.get(path).status_code in (401, 403)
    assert client.get(path, headers={"Authorization": "Bearer invalid"}).status_code == 401


def test_device_connection_is_required(make_account):
    account = make_account()
    source, target = enroll(account, "source"), enroll(account, "target")
    delivery = SignedDelivery(source, target)
    assert source.post(delivery).status_code == 403
    with account.ws_raw(source.id, token=source.token) as pending:
        assert pending.receive_json()["type"] == "auth_challenge"
        assert source.post(delivery).status_code == 403
    with source.online():
        assert source.post(delivery).status_code == 200
    with target.online():
        assert target.get(delivery.grant_id).status_code == 200


def test_token_shared_by_two_devices_is_ambiguous(make_account):
    account = make_account()
    source, target = enroll(account, "source"), enroll(account, "target")
    target.token = source.token
    with source.online(), target.online():
        assert source.post(SignedDelivery(source, target)).status_code == 403


def test_logins_never_share_a_token(client, make_account):
    account = make_account()
    credentials = {"username": account.username, "password": "password123"}
    tokens = {client.post("/login", json=credentials).json()["access_token"] for _ in range(3)}
    assert len(tokens) == 3


def test_connection_manager_forgets_logins():
    manager, socket = ConnectionManager(), object()
    user, device, login = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    manager.add_pending(user, socket, device, login)
    assert manager.authenticated_device(user, login) is None
    manager.authenticate(user, socket)
    assert manager.authenticated_device(user, login) == device
    assert manager.authenticated_device(uuid.uuid4(), login) is None
    manager.remove(user, socket)
    assert manager.authenticated_device(user, login) is None and not manager._logins


def test_identical_replay_is_idempotent(devices, uploaded):
    assert devices.source.post(uploaded).json() == {"ref": uploaded.ref}


def test_concurrent_identical_uploads_store_once(devices):
    delivery = SignedDelivery(devices.source, devices.target)
    with ThreadPoolExecutor(4) as pool:
        responses = list(pool.map(lambda _: devices.source.post(delivery), range(4)))
    assert [response.status_code for response in responses] == [200] * 4
    assert {response.json()["ref"] for response in responses} == {delivery.ref}


@pytest.mark.parametrize("field", ["packet", "snapshot", "terms"])
def test_same_grant_id_with_different_content_conflicts(devices, uploaded, field):
    if field == "terms":
        other = SignedDelivery(devices.source, devices.target, grant_id=uploaded.grant_id).body()
    elif field == "packet":
        original = uploaded.body()
        uploaded.seal()
        other = uploaded.body()
        assert other["packet"] != original["packet"]
    else:
        other = uploaded.body(snapshot=b"different")
    before = stored(uploaded.grant_id)
    assert devices.source.call("POST", uploaded.grant_id, json=other).status_code == 409
    assert stored(uploaded.grant_id) == before


def test_expired_grant_is_gone(devices, uploaded):
    now = int(time.time())
    late = SignedDelivery(devices.source, devices.target, issued=now - 300, expires=now)
    assert devices.source.post(late).status_code == 410
    shift_expiry(uploaded.grant_id, -1)
    assert devices.target.get(uploaded.grant_id).status_code == 410
    assert devices.source.post(uploaded).status_code == 410
    assert devices.source.delete(uploaded.grant_id).status_code == 204


@pytest.mark.parametrize("offsets", [(0, 301), (0, 0), (10, 5), (60, 120)])
def test_invalid_lifetime_is_rejected(devices, offsets):
    now = int(time.time())
    delivery = SignedDelivery(devices.source, devices.target, issued=now + offsets[0], expires=now + offsets[1])
    assert devices.source.post(delivery).status_code == 422


@pytest.mark.parametrize("role", ["source", "target"])
def test_device_revocation_closes_transfer_and_notifies_both(devices, uploaded, role):
    revoked = getattr(devices, role)
    assert devices.account.client.delete(f"/devices/{revoked.id}", headers=devices.account.headers).status_code == 200
    assert_notice(devices.source_ws, "recovery_revoked", uploaded.grant_id)
    assert_notice(devices.target_ws, "recovery_revoked", uploaded.grant_id)
    row = stored(uploaded.grant_id)
    assert (row.status, row.snapshot) == ("revoked", None)
    assert revoked.get(uploaded.grant_id).status_code == 401
    if role == "source":
        assert devices.target.get(uploaded.grant_id).status_code == 410
    else:
        assert devices.source.post(uploaded).status_code == 410
        assert devices.source.post(SignedDelivery(devices.source, devices.target)).status_code == 410


def test_revocation_racing_uploads_leaves_nothing_active(devices):
    deliveries = [SignedDelivery(devices.source, devices.target) for _ in range(4)]
    path = f"/devices/{devices.target.id}"
    with ThreadPoolExecutor(5) as pool:
        uploads = [pool.submit(devices.source.post, delivery) for delivery in deliveries]
        revocation = pool.submit(devices.account.client.delete, path, headers=devices.account.headers)
        codes = {upload.result().status_code for upload in uploads}
        assert revocation.result().status_code == 200
    assert codes <= {200, 410}
    assert all(row is None or row.status == "revoked" for row in (stored(item.grant_id) for item in deliveries))


def test_revoking_unrelated_device_keeps_transfer(devices, uploaded):
    devices.account.client.delete(f"/devices/{devices.third.id}", headers=devices.account.headers)
    assert devices.target.get(uploaded.grant_id).status_code == 200


def tampered(raw: bytes) -> bytes:
    data = json.loads(raw)
    terms = data["terms"] if "terms" in data else data["metadata"]["terms"]
    terms["backup_ref"] = "two.enc"
    return canonical(data)


@pytest.mark.parametrize("field", ["grant", "packet", "snapshot"])
def test_tampered_content_is_rejected(devices, field):
    delivery = SignedDelivery(devices.source, devices.target)
    raw = getattr(delivery, field)
    changed = raw + b"x" if field == "snapshot" else tampered(raw)
    response = devices.source.call("POST", delivery.grant_id, json=delivery.body(**{field: changed}))
    assert response.status_code == 422
    assert stored(delivery.grant_id) is None


@pytest.mark.parametrize("forged", ["source_key", "target_key", "packet"])
def test_forged_signature_is_rejected(devices, forged):
    delivery = SignedDelivery(devices.source, devices.target)
    fake = Ed25519PrivateKey.generate()
    if forged == "packet":
        delivery.seal(key=fake)
    else:
        delivery.sign(**{forged: fake})
    assert devices.source.post(delivery).status_code == 422


@pytest.mark.parametrize(
    "metadata", [{"suite": "0020/0001/0002"}, {"version": 2}, {"version": True}, {"grant": "0" * 64}, {"extra": 1}]
)
def test_packet_metadata_must_match_grant(devices, metadata):
    delivery = SignedDelivery(devices.source, devices.target)
    delivery.seal(**metadata)
    assert devices.source.post(delivery).status_code == 422


def test_packet_ciphertext_length_must_match_key_count(devices):
    delivery = SignedDelivery(devices.source, devices.target)
    delivery.seal(ciphertext=bytes(112))
    assert devices.source.post(delivery).status_code == 422


@pytest.mark.parametrize(
    "overrides",
    [
        {"version": True},
        {"purpose": "other"},
        {"challenge": b64encode(bytes(32))},
        {"backup_ref": "../one.enc"},
        {"archive_keys": ["ab" * 16, "cd" * 16]},
        {"unexpected": 1},
        {"source": {"x25519": "0" * 64, "ed25519": "1" * 64}},
        {"backup_digest": "0" * 64},
    ],
)
def test_invalid_terms_are_rejected_even_when_signed(devices, overrides):
    assert devices.source.post(SignedDelivery(devices.source, devices.target, **overrides)).status_code == 422


def test_grant_for_other_server_is_forbidden(devices):
    delivery = SignedDelivery(devices.source, devices.target, server_id="other-server")
    assert devices.source.post(delivery).status_code == 403


def test_path_must_match_signed_grant_id(devices):
    delivery = SignedDelivery(devices.source, devices.target)
    assert devices.source.call("POST", str(uuid.uuid4()), json=delivery.body()).status_code == 422


def test_malformed_body_is_rejected_without_echoing_input(devices):
    delivery = SignedDelivery(devices.source, devices.target)
    body = delivery.body()
    duplicate = '{"grant":"QQ==",' + json.dumps(body)[1:]
    cases = [
        {"content": b"not json"},
        {"content": b"\xff"},
        {"content": b"[" * 100_000},
        {"content": duplicate},
        {"json": []},
        {"json": {**body, "extra": "x"}},
        {"json": {**body, "grant": 1}},
        {"json": {**body, "snapshot": ""}},
        {"json": {**body, "grant": "secret-marker!"}},
        {"json": {**body, "snapshot": non_canonical_base64(b64encode(b"1234"))}},
    ]
    assert len(cases) <= settings.recovery_uploads_per_minute
    for case in cases:
        response = devices.source.call("POST", delivery.grant_id, **case)
        assert response.status_code == 422, case
        assert "secret-marker" not in response.text


def test_maximum_snapshot_round_trip(devices):
    delivery = SignedDelivery(devices.source, devices.target, snapshot=bytes(10 * MIB))
    assert devices.source.post(delivery).status_code == 200
    downloaded = devices.target.get(delivery.grant_id)
    assert downloaded.json() == delivery.body()
    client_limit = 4 * ((10 * MIB + 2) // 3) + 3 * 16384 + 1024
    assert len(downloaded.content) <= client_limit


@pytest.mark.parametrize("field, size", [("grant", 16385), ("packet", 16385), ("snapshot", 10 * MIB + 1)])
def test_oversized_field_is_rejected(devices, field, size):
    delivery = SignedDelivery(devices.source, devices.target)
    response = devices.source.call("POST", delivery.grant_id, json=delivery.body(**{field: bytes(size)}))
    assert response.status_code == 413


@pytest.mark.parametrize("chunked", [False, True])
def test_oversized_body_is_rejected(devices, chunked):
    size = recovery.MAX_BODY_BYTES + 1
    content = (bytes(MIB) for _ in range(size // MIB + 1)) if chunked else bytes(size)
    assert devices.source.call("POST", str(uuid.uuid4()), content=content).status_code == 413


def test_active_transfer_quota_is_released_on_cancel(devices, monkeypatch):
    monkeypatch.setattr(settings, "recovery_max_active_transfers", 1)
    first, second = (SignedDelivery(devices.source, devices.target) for _ in range(2))
    assert devices.source.post(first).status_code == 200
    assert devices.source.post(second).status_code == 429
    assert devices.source.post(first).status_code == 200
    devices.source.delete(first.grant_id)
    assert devices.source.post(second).status_code == 200


def test_expired_transfer_does_not_use_quota(devices, uploaded, monkeypatch):
    monkeypatch.setattr(settings, "recovery_max_active_transfers", 1)
    shift_expiry(uploaded.grant_id, -1)
    assert devices.source.post(SignedDelivery(devices.source, devices.target)).status_code == 200


def test_account_byte_quota(devices, monkeypatch):
    delivery = SignedDelivery(devices.source, devices.target)
    size = len(delivery.grant) + len(delivery.packet) + len(delivery.snapshot)
    monkeypatch.setattr(settings, "recovery_max_account_bytes", size - 1)
    assert devices.source.post(delivery).status_code == 429
    monkeypatch.setattr(settings, "recovery_max_account_bytes", size)
    assert devices.source.post(delivery).status_code == 200


def test_quota_holds_under_concurrency(devices, monkeypatch):
    monkeypatch.setattr(settings, "recovery_max_active_transfers", 2)
    deliveries = [SignedDelivery(devices.source, devices.target) for _ in range(6)]
    with ThreadPoolExecutor(6) as pool:
        codes = sorted(response.status_code for response in pool.map(devices.source.post, deliveries))
    assert codes == [200, 200, 429, 429, 429, 429]


def test_request_rate_limits(devices, monkeypatch):
    monkeypatch.setattr(recovery, "upload_limiter", RateLimiter(1))
    monkeypatch.setattr(recovery, "request_limiter", RateLimiter(1))
    delivery = SignedDelivery(devices.source, devices.target)
    assert devices.source.post(delivery).status_code == 200
    limited = devices.source.post(delivery)
    assert limited.status_code == 429
    assert 1 <= int(limited.headers["retry-after"]) <= 60
    assert devices.target.get(delivery.grant_id).status_code == 200
    assert devices.target.get(delivery.grant_id).status_code == 429


def test_rate_limiter_window_and_sweep():
    now = 0.0
    limiter = RateLimiter(2, 10, clock=lambda: now)
    assert limiter.acquire("a") is None and limiter.acquire("a") is None
    assert limiter.acquire("a") == 10
    assert limiter.acquire("b") is None
    now = 10.0
    assert limiter.acquire("a") is None
    for key in range(RateLimiter.SWEEP_THRESHOLD):
        limiter.acquire(key)
    now = 30.0
    limiter.acquire("a")
    assert len(limiter._hits) == 1


def test_cleaner_removes_content_then_record(devices, uploaded):
    pending = str(uuid.uuid4())
    devices.source.delete(pending)
    shift_expiry(uploaded.grant_id, -1)
    now = utc_now()

    def cleaner(offset):
        return RecoveryCleaner(database, interval=1, retention=600, clock=lambda: now + timedelta(seconds=offset))

    def cancellation_exists():
        with database.session_factory() as session:
            return session.get(RecoveryCancellation, (uuid.UUID(pending), uuid.UUID(devices.source.id))) is not None

    cleaner(0).run_once()
    row = stored(uploaded.grant_id)
    assert (row.status, row.grant, row.packet, row.snapshot) == ("expired", None, None, None)
    assert devices.target.get(uploaded.grant_id).status_code == 410
    assert cancellation_exists()
    cleaner(601).run_once()
    assert stored(uploaded.grant_id) is None and not cancellation_exists()


def test_closed_transfer_cannot_keep_content(uploaded):
    with pytest.raises(IntegrityError), database.engine.begin() as connection:
        connection.execute(
            text("UPDATE recovery_transfers SET status = 'cancelled' WHERE grant_id = :id"), {"id": uploaded.grant_id}
        )
