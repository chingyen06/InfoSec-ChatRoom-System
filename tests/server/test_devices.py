import uuid

from .conftest import b64


def test_register_and_list(make_account, client):
    alice = make_account()
    device = alice.register_device()
    assert device["status"] == "active"
    listed = client.get("/devices", headers=alice.headers).json()
    assert [d["id"] for d in listed] == [device["id"]]


def test_duplicate_key_rejected(make_account, client):
    alice = make_account()
    body = {"name": "a", "x25519_public_key": b64(32), "ed25519_public_key": b64(32)}
    assert client.post("/devices", json=body, headers=alice.headers).status_code == 201
    assert client.post("/devices", json=body, headers=alice.headers).status_code == 409


def test_invalid_public_key_rejected(make_account, client):
    alice = make_account()
    for bad in (b64(31), "not base64!!", b64(33)):
        body = {"name": "a", "x25519_public_key": bad, "ed25519_public_key": b64(32)}
        assert client.post("/devices", json=body, headers=alice.headers).status_code == 422


def test_requires_auth(client):
    assert client.post("/devices", json={}).status_code in (401, 403)


def test_peer_lookup_returns_only_active_public_data(make_account, client):
    alice, bob = make_account(), make_account()
    active = bob.register_device("phone")
    revoked = bob.register_device("old")
    client.delete(f"/devices/{revoked['id']}", headers=bob.headers)
    devices = client.get(f"/users/{bob.username}/devices", headers=alice.headers).json()
    assert [d["id"] for d in devices] == [active["id"]]
    assert "status" not in devices[0]
    assert client.get("/users/nobody-here/devices", headers=alice.headers).status_code == 404


def test_get_device(make_account, client):
    alice, bob = make_account(), make_account()
    device = bob.register_device()
    response = client.get(f"/devices/{device['id']}", headers=alice.headers)
    assert response.json()["ed25519_public_key"] == device["ed25519_public_key"]
    assert client.get(f"/devices/{uuid.uuid4()}", headers=alice.headers).status_code == 404


def test_revoke_permissions(make_account, client):
    alice, bob = make_account(), make_account()
    device = alice.register_device()
    assert client.delete(f"/devices/{device['id']}", headers=bob.headers).status_code == 403
    assert client.delete(f"/devices/{uuid.uuid4()}", headers=alice.headers).status_code == 404
    revoked = client.delete(f"/devices/{device['id']}", headers=alice.headers).json()
    assert revoked["status"] == "revoked" and revoked["revoked_at"]
