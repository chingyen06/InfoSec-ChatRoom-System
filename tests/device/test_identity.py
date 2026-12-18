import base64
from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.context import ApplicationContractError
from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial
from client.crypto.fingerprint import generate_fingerprint
from client.crypto.key_manager import generate_ed25519_keypair, generate_x25519_keypair, serialize_public_key
from client.device.identity import DeviceError, DeviceState, device_fingerprints, validate_material, validate_scope
from client.domain.context import AccountScope


def encoded(key):
    return base64.b64encode(serialize_public_key(key)).decode("ascii")


def test_scope_binding_and_fingerprints():
    scope = AccountScope("https://CHAT.test:443/", uuid4())
    x = generate_x25519_keypair()[1]
    e = generate_ed25519_keypair()[1]
    material = DeviceKeyMaterial(scope, "test", encoded(x), encoded(e), "x", "e")
    device = uuid4()
    identity = DeviceIdentity(scope, str(device).upper(), "x", "e")
    assert identity.device_id == str(device)
    assert scope.server_url == "https://chat.test"
    validate_material(scope, material, identity)
    assert device_fingerprints(scope, material) == (generate_fingerprint(x), generate_fingerprint(e))
    for other in (replace(scope, account_id=uuid4()), replace(scope, server_url="https://other.test")):
        with pytest.raises(DeviceError):
            validate_material(other, material)
        with pytest.raises(DeviceError):
            validate_material(scope, material, replace(identity, scope=other))
    with pytest.raises(DeviceError):
        validate_material(scope, material, replace(identity, ed25519_key_ref="other"))
    with pytest.raises(DeviceError):
        validate_material(scope, replace(material, ed25519_key_ref="x"))
    with pytest.raises(DeviceError):
        validate_material(scope, replace(material, ed25519_public_key=encoded(x)))
    with pytest.raises(ApplicationContractError):
        replace(identity, device_id="bad")
    for invalid in ("", "!", "A" * 42 + "B="):
        with pytest.raises(ApplicationContractError):
            replace(material, x25519_public_key=invalid)
    for field in ("x25519_public_key", "ed25519_public_key"):
        with pytest.raises(DeviceError):
            validate_material(scope, replace(material, **{field: base64.b64encode(bytes(32)).decode()}))
    for field in ("x25519_key_ref", "ed25519_key_ref"):
        with pytest.raises(ApplicationContractError):
            replace(material, **{field: "bad\nreference"})


def test_invalid_scope():
    with pytest.raises(ValueError):
        AccountScope("https://user@chat.test", uuid4())
    with pytest.raises(ValueError):
        AccountScope("https://chat.test", "invalid")
    with pytest.raises(DeviceError):
        validate_scope(None)


@pytest.mark.parametrize("source", list(DeviceState))
@pytest.mark.parametrize("target", list(DeviceState))
def test_transitions(source, target):
    if (source.name, target.name) in {("UNPROVISIONED", "PROVISIONED"), ("PROVISIONED", "BOUND"),
                                      ("BOUND", "REVOKED"), ("PROVISIONED", "REVOKED")}:
        source.require_transition(target)
    else:
        with pytest.raises(DeviceError):
            source.require_transition(target)
