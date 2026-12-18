"""Test-only volatile key backend. Never install in a production client."""

import base64
import secrets
from dataclasses import dataclass, replace
from threading import Lock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial
from client.crypto import key_manager
from client.device.identity import DeviceError, DeviceState, validate_material, validate_scope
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


class MemoryDeviceStore:
    """Single local device per account scope, shared by test providers."""

    def __init__(self):
        self._lock = Lock()
        self._records: dict[AccountScope, _Record] = {}

    def provision(self, scope: AccountScope, name: str) -> DeviceKeyMaterial:
        validate_scope(scope)
        with self._lock:
            if scope in self._records:
                raise DeviceError("Device already provisioned")
            DeviceState.UNPROVISIONED.require_transition(DeviceState.PROVISIONED)
            record = _generate(scope, name)
            self._records[scope] = record
            return replace(record.material)

    def _checked(self, scope: AccountScope) -> _Record | None:
        """Read under the store lock. Only an absent entry is unprovisioned."""
        validate_scope(scope)
        if scope not in self._records:
            return None
        record = self._records[scope]
        if type(record) is not _Record:
            raise DeviceError("Invalid device record")
        record.check(scope)
        return record

    def revoke(self, identity: DeviceIdentity) -> None:
        """Apply an explicit local decision, never a directory notification."""
        if type(identity) is not DeviceIdentity:
            raise DeviceError("Invalid device identity")
        validate_scope(identity.scope)
        with self._lock:
            record = self._records.get(identity.scope)
            if type(record) is not _Record or record.identity != identity:
                raise DeviceError("Device binding mismatch")
            if record.state is DeviceState.REVOKED:
                return
            record.check(identity.scope)
            record.state.require_transition(DeviceState.REVOKED)
            self._records[identity.scope] = replace(record, state=DeviceState.REVOKED)


class MemoryDeviceProvider:
    """Test-only DeviceProvisioningProvider. No disk persistence or implicit generation."""

    def __init__(self, store: MemoryDeviceStore):
        self._store = store

    async def load_identity(self, scope: AccountScope) -> DeviceIdentity | None:
        with self._store._lock:
            record = self._store._checked(scope)
            if record is None or record.identity is None:
                return None
            return replace(record.identity)

    async def load_material(self, scope: AccountScope) -> DeviceKeyMaterial | None:
        with self._store._lock:
            record = self._store._checked(scope)
            return None if record is None else replace(record.material)

    async def bind_device(self, material: DeviceKeyMaterial, device_id: str) -> DeviceIdentity:
        if type(material) is not DeviceKeyMaterial:
            raise DeviceError("Invalid device material")
        scope = material.scope
        with self._store._lock:
            record = self._store._checked(scope)
            if record is None or record.material != material:
                raise DeviceError("Device material mismatch")
            try:
                identity = DeviceIdentity(scope, device_id, *record.references)
            except ValueError:
                raise DeviceError("Invalid device identifier") from None
            if record.identity == identity:
                return identity
            record.state.require_transition(DeviceState.BOUND)
            bound = replace(record, state=DeviceState.BOUND, identity=identity)
            bound.check(scope)
            self._store._records[scope] = bound
            return replace(identity)
