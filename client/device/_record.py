import base64
import secrets
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial
from client.crypto import key_manager
from client.device.identity import DeviceError, DeviceState, validate_material
from client.domain.context import AccountScope


def _encode(public_key):
    return base64.b64encode(key_manager.serialize_public_key(public_key)).decode("ascii")


@dataclass(frozen=True, slots=True, repr=False)
class _Record:
    material: DeviceKeyMaterial
    x_key: X25519PrivateKey
    e_key: Ed25519PrivateKey
    references: tuple[str, str]
    state: DeviceState = DeviceState.PROVISIONED
    identity: DeviceIdentity | None = None

    def check(self, scope: AccountScope) -> None:
        validate_material(scope, self.material, self.identity)
        if self.references != (self.material.x25519_key_ref, self.material.ed25519_key_ref):
            raise DeviceError("Device key reference mismatch")
        if not isinstance(self.x_key, X25519PrivateKey) or not isinstance(self.e_key, Ed25519PrivateKey):
            raise DeviceError("Missing device keys")
        if (_encode(self.x_key.public_key()) != self.material.x25519_public_key
                or _encode(self.e_key.public_key()) != self.material.ed25519_public_key):
            raise DeviceError("Device key mismatch")
        expected = DeviceState.PROVISIONED if self.identity is None else DeviceState.BOUND
        if self.state is not expected:
            raise DeviceError("Device unavailable")


def _generate(scope, name):
    try:
        x_key, x_public = key_manager.generate_x25519_keypair()
        e_key, e_public = key_manager.generate_ed25519_keypair()
        material = DeviceKeyMaterial(scope, name, _encode(x_public), _encode(e_public),
                                     secrets.token_urlsafe(32), secrets.token_urlsafe(32))
        record = _Record(material, x_key, e_key, (material.x25519_key_ref, material.ed25519_key_ref))
        record.check(scope)
        return record
    except Exception:
        raise DeviceError("Device key generation failed") from None
