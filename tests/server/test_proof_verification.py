import base64
import uuid

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.database import database
from app.device_auth import SIGNATURE_DOMAIN, AuthError, ChallengeService, build_signing_input

from .conftest import AUTH_SIGNATURE_DOMAIN, auth_signing_input, b64, sign_auth


@pytest.fixture
def issue(client):
    sessions = []

    def factory(account, device, connection_id=None):
        session = database.session_factory()
        sessions.append(session)
        service = ChallengeService(session, server_id="test-server", ttl_seconds=60)
        connection_id = connection_id or uuid.uuid4()
        issued = service.issue(uuid.UUID(account.id), uuid.UUID(device["id"]), connection_id)
        return service, issued

    yield factory
    for session in sessions:
        session.close()


def verify(service, issued, signature, *, user_id=None, device_id=None, connection_id=None):
    return service.verify_proof(
        issued.id,
        user_id or issued.user_id,
        device_id or issued.device_id,
        connection_id or issued.connection_id,
        signature,
    )


def test_signing_input_matches_documented_vector():
    """固定測試向量：Client 與 Server 必須對同一份 data 產生完全相同的位元組。"""
    data = {
        "version": 2,
        "purpose": "device_auth",
        "server_id": "srv",
        "account_id": "11111111-1111-4111-8111-111111111111",
        "device_id": "22222222-2222-4222-8222-222222222222",
        "connection_id": "33333333-3333-4333-8333-333333333333",
        "challenge_id": "44444444-4444-4444-8444-444444444444",
        "challenge": base64.b64encode(bytes(range(32))).decode(),
        "issued_at": 1893456000,
        "expires_at": 1893456060,
    }
    expected = (
        b"InfoSec-ChatRoom/v2/device-auth/signature\x00"
        b'{"account_id":"11111111-1111-4111-8111-111111111111",'
        b'"challenge":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",'
        b'"challenge_id":"44444444-4444-4444-8444-444444444444",'
        b'"connection_id":"33333333-3333-4333-8333-333333333333",'
        b'"device_id":"22222222-2222-4222-8222-222222222222",'
        b'"expires_at":1893456060,"issued_at":1893456000,"purpose":"device_auth",'
        b'"server_id":"srv","version":2}'
    )
    assert build_signing_input(data) == expected == auth_signing_input(data)
    assert SIGNATURE_DOMAIN == AUTH_SIGNATURE_DOMAIN


def test_valid_proof_is_accepted(make_account, issue):
    alice = make_account()
    device = alice.register_device()
    service, issued = issue(alice, device)
    signature = sign_auth(alice.private_keys[device["id"]], issued.to_frame_data())
    assert str(verify(service, issued, signature).id) == device["id"]


def test_replayed_proof_is_rejected(make_account, issue):
    alice = make_account()
    device = alice.register_device()
    service, issued = issue(alice, device)
    signature = sign_auth(alice.private_keys[device["id"]], issued.to_frame_data())
    verify(service, issued, signature)
    with pytest.raises(AuthError) as error:
        verify(service, issued, signature)
    assert error.value.code == "auth_failed"


def test_wrong_signature_is_rejected_and_burns_the_challenge(make_account, issue):
    alice = make_account()
    device = alice.register_device()
    key = alice.private_keys[device["id"]]
    service, issued = issue(alice, device)
    good = bytearray(base64.b64decode(sign_auth(key, issued.to_frame_data())))
    good[10] ^= 0x01
    with pytest.raises(AuthError) as error:
        verify(service, issued, base64.b64encode(bytes(good)).decode())
    assert error.value.code == "auth_failed"
    with pytest.raises(AuthError):  # 同一個 Challenge 不能用正確簽章重試
        verify(service, issued, sign_auth(key, issued.to_frame_data()))


def test_signature_from_a_different_key_is_rejected(make_account, issue):
    alice = make_account()
    device = alice.register_device()
    service, issued = issue(alice, device)
    with pytest.raises(AuthError) as error:
        verify(service, issued, sign_auth(Ed25519PrivateKey.generate(), issued.to_frame_data()))
    assert error.value.code == "auth_failed"


@pytest.mark.parametrize(
    "tamper",
    [
        lambda d: {**d, "connection_id": str(uuid.uuid4())},
        lambda d: {**d, "device_id": str(uuid.uuid4())},
        lambda d: {**d, "account_id": str(uuid.uuid4())},
        lambda d: {**d, "server_id": "another-server"},
        lambda d: {**d, "expires_at": d["expires_at"] + 3600},
        lambda d: {**d, "challenge": base64.b64encode(bytes(32)).decode()},
        lambda d: {**d, "purpose": "message"},
        lambda d: {k: v for k, v in d.items() if k != "purpose"},
    ],
)
def test_signature_over_tampered_data_is_rejected(make_account, issue, tamper):
    alice = make_account()
    device = alice.register_device()
    service, issued = issue(alice, device)
    forged = sign_auth(alice.private_keys[device["id"]], tamper(issued.to_frame_data()))
    with pytest.raises(AuthError) as error:
        verify(service, issued, forged)
    assert error.value.code == "auth_failed"


def test_signature_without_domain_separation_is_rejected(make_account, issue):
    alice = make_account()
    device = alice.register_device()
    service, issued = issue(alice, device)
    raw = issued.signing_input()[len(AUTH_SIGNATURE_DOMAIN):]
    signature = base64.b64encode(alice.private_keys[device["id"]].sign(raw)).decode()
    with pytest.raises(AuthError) as error:
        verify(service, issued, signature)
    assert error.value.code == "auth_failed"


def test_signature_from_another_signing_domain_is_rejected(make_account, issue):
    """訊息簽章網域下的簽章不能拿來當裝置認證。"""
    alice = make_account()
    device = alice.register_device()
    service, issued = issue(alice, device)
    other_domain = b"InfoSec-ChatRoom/v2/message/signature\x00" + issued.signing_input()[len(AUTH_SIGNATURE_DOMAIN):]
    signature = base64.b64encode(alice.private_keys[device["id"]].sign(other_domain)).decode()
    with pytest.raises(AuthError):
        verify(service, issued, signature)


def test_cross_account_device_and_connection_are_rejected(make_account, issue):
    alice, mallory = make_account(), make_account()
    device = alice.register_device()
    second = alice.register_device("second")
    mallory_device = mallory.register_device()
    key = alice.private_keys[device["id"]]
    service, issued = issue(alice, device)
    signature = sign_auth(key, issued.to_frame_data())
    for kwargs in (
        {"user_id": uuid.UUID(mallory.id)},
        {"device_id": uuid.UUID(second["id"])},
        {"device_id": uuid.UUID(mallory_device["id"])},
        {"connection_id": uuid.uuid4()},
    ):
        with pytest.raises(AuthError) as error:
            verify(service, issued, signature, **kwargs)
        assert error.value.code == "auth_failed", kwargs
    verify(service, issued, signature)  # 綁定錯誤不會消耗合法的 Challenge


@pytest.mark.parametrize("signature", ["", "not base64!!", b64(63), b64(65), 123])
def test_malformed_signature_is_rejected(make_account, issue, signature):
    alice = make_account()
    device = alice.register_device()
    service, issued = issue(alice, device)
    with pytest.raises(AuthError) as error:
        verify(service, issued, signature)
    assert error.value.code == "auth_failed"


def test_revoked_device_proof_is_rejected(make_account, issue, client):
    alice = make_account()
    device = alice.register_device()
    service, issued = issue(alice, device)
    signature = sign_auth(alice.private_keys[device["id"]], issued.to_frame_data())
    client.delete(f"/devices/{device['id']}", headers=alice.headers)
    with pytest.raises(AuthError) as error:
        verify(service, issued, signature)
    assert (error.value.code, error.value.close_code) == ("device_revoked", 4403)
