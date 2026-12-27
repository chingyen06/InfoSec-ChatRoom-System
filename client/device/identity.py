"""Local identity checks. Registration alone establishes no peer trust."""

import base64
from dataclasses import replace
from enum import StrEnum

from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial
from client.crypto.fingerprint import generate_fingerprint
from client.crypto.key_manager import deserialize_ed25519_public_key, deserialize_x25519_public_key
from client.domain.context import AccountScope


class DeviceError(Exception):
    """Local device state is unavailable or inconsistent."""


class DeviceState(StrEnum):
    UNPROVISIONED = "unprovisioned"
    PROVISIONED = "provisioned"
    BOUND = "bound"
    REVOKED = "revoked"

    def require_transition(self, target: "DeviceState") -> None:
        allowed = {
            DeviceState.UNPROVISIONED: (DeviceState.PROVISIONED,),
            DeviceState.PROVISIONED: (DeviceState.BOUND, DeviceState.REVOKED),
            DeviceState.BOUND: (DeviceState.REVOKED,),
            DeviceState.REVOKED: (),
        }
        if type(target) is not DeviceState or target not in allowed[self]:
            raise DeviceError("Invalid device transition")


def validate_scope(scope: AccountScope) -> None:
    try:
        if type(scope) is AccountScope and scope == AccountScope(scope.server_url, scope.account_id):
            return
    except (ValueError, AttributeError):
        pass
    raise DeviceError("Invalid account scope")


def validate_material(scope: AccountScope, material: DeviceKeyMaterial,
                      identity: DeviceIdentity | None = None) -> None:
    validate_scope(scope)
    if type(material) is not DeviceKeyMaterial or material.scope != scope:
        raise DeviceError("Device material unavailable")
    # Reapply the application contracts even for records restored from storage.
    try:
        replace(material)
        if identity is not None:
            if type(identity) is not DeviceIdentity:
                raise DeviceError("Invalid device identity")
            expected = DeviceIdentity(scope, identity.device_id, material.x25519_key_ref, material.ed25519_key_ref)
            if identity != expected:
                raise DeviceError("Device binding mismatch")
    except (ValueError, AttributeError):
        raise DeviceError("Invalid device metadata") from None
    if material.x25519_key_ref == material.ed25519_key_ref:
        raise DeviceError("Duplicate key reference")
    if material.x25519_public_key == material.ed25519_public_key:
        raise DeviceError("Duplicate public key")
    for encoded in (material.x25519_public_key, material.ed25519_public_key):
        if base64.b64decode(encoded, validate=True) == bytes(32):
            raise DeviceError("Invalid public key")


def device_fingerprints(scope: AccountScope, material: DeviceKeyMaterial) -> tuple[str, str]:
    """Return X25519 and Ed25519 fingerprints in that order."""
    validate_material(scope, material)
    x = deserialize_x25519_public_key(base64.b64decode(material.x25519_public_key, validate=True))
    e = deserialize_ed25519_public_key(base64.b64decode(material.ed25519_public_key, validate=True))
    return generate_fingerprint(x), generate_fingerprint(e)
