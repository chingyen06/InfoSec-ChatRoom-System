"""Version 1 local device key envelope. The complete header is authenticated."""

import json
import os
from dataclasses import asdict
from threading import BoundedSemaphore

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial
from client.crypto import encryption, key_manager
from client.crypto.serialization import decode_base64
from client.device._record import _Record
from client.device.identity import DeviceError, DeviceState, validate_material


class MissingKeys(DeviceError):
    pass


class LockedKeys(DeviceError):
    pass


class CorruptKeys(DeviceError):
    pass


class RevokedKeys(DeviceError):
    pass


MAX_SIZE = 16384
_KDF = {"algorithm": "scrypt", "n": 131072, "r": 8, "p": 1}
_FORMAT = {
    "domain": "InfoSec-ChatRoom/device-keys",
    "version": 1,
    "cipher": "AES-256-GCM",
    "kdf": _KDF,
    "keys": [["X25519", "key-agreement"], ["Ed25519", "signing"]],
}


def _header(material, identity, salt, revoked=False):
    state = DeviceState.BOUND if identity else DeviceState.PROVISIONED
    if revoked:
        if identity is None:
            raise CorruptKeys("Unbound revocation")
        state = DeviceState.REVOKED
    fields = dict(_FORMAT, material=asdict(material), salt=salt.hex(), state=state.value,
                  device_id=identity.device_id if identity else None)
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")


# Bound concurrent memory use even when separate accounts are opened together.
_kdf_slot = BoundedSemaphore(1)


def _derive(secret, salt):
    if type(secret) is not bytes or not secret:
        raise LockedKeys("Unlock required")
    with _kdf_slot:
        return Scrypt(salt=salt, length=32, n=_KDF["n"], r=_KDF["r"], p=_KDF["p"]).derive(secret)


def _seal(record, secret, *, revoked=False):
    record.check(record.material.scope)
    salt = os.urandom(16)
    aad = _header(record.material, record.identity, salt, revoked)
    if len(aad) + 93 > MAX_SIZE:
        raise CorruptKeys("Device metadata too large")
    key = _derive(secret, salt)
    payload = b"" if revoked else (
        key_manager.serialize_private_key(record.x_key) + key_manager.serialize_private_key(record.e_key)
    )
    nonce, ciphertext = encryption.encrypt_message(key, payload, aad)
    return aad + b"\n" + nonce + ciphertext


def _open(blob, scope, secret, *, already_revoked=None, verification_device=None):
    try:
        if len(blob) > MAX_SIZE:
            raise ValueError
        aad, data = blob.split(b"\n", 1)
        fields = json.loads(aad.decode("ascii"))
        salt = bytes.fromhex(fields["salt"])
        metadata = fields["material"]
        if metadata.pop("scope") != asdict(scope) or len(salt) != 16:
            raise ValueError
        material = DeviceKeyMaterial(scope=scope, **metadata)
        refs = (material.x25519_key_ref, material.ed25519_key_ref)
        device_id = fields["device_id"]
        identity = None if device_id is None else DeviceIdentity(scope, device_id, *refs)
        validate_material(scope, material, identity)
        revoked = fields["state"] == DeviceState.REVOKED
        # Exact comparison rejects duplicate fields, unexpected versions and KDF costs.
        if aad != _header(material, identity, salt, revoked) or len(data) != (28 if revoked else 92):
            raise ValueError
        key = _derive(secret, salt)
        payload = encryption.decrypt_message(key, data[:12], data[12:], aad)
        if verification_device is not None:
            if identity is None or identity.device_id != verification_device:
                raise ValueError
            return key_manager.deserialize_ed25519_public_key(decode_base64(material.ed25519_public_key))
        if revoked:
            if identity == already_revoked:
                return None
            raise RevokedKeys("Device revoked")
        record = _Record(material, key_manager.deserialize_x25519_private_key(payload[:32]),
                         key_manager.deserialize_ed25519_private_key(payload[32:]), refs,
                         DeviceState(fields["state"]), identity)
        record.check(scope)
        return record
    except (LockedKeys, RevokedKeys):
        raise
    except InvalidTag:
        raise LockedKeys("Device key authentication failed") from None
    except (ValueError, TypeError, AttributeError, KeyError, RecursionError, DeviceError):
        raise CorruptKeys("Invalid device key container") from None
