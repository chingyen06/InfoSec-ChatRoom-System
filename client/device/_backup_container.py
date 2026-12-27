"""Private, versioned backup-key envelope. No key metadata is needed to select a file."""

import os
from dataclasses import asdict

from client.crypto.encryption import decrypt_message, encrypt_message
from client.device._container import _derive
from client.device.backup_keys import (
    BackupKeySet, KeyFailure, KeyPurpose, KeyState, RecoveryKeyError, _SnapshotKey,
)
from client.protocol.canonical import MAX_JSON_BYTES, canonical_json_bytes, strict_json_loads


_DOMAIN = BackupKeySet.DOMAIN.encode("ascii") + b"\x00"
_PREFIX = _DOMAIN + bytes([BackupKeySet.VERSION])
_LIMIT = len(_PREFIX) + 16 + 12 + MAX_JSON_BYTES + 16
_MAX_KEYS = 512


def _aad(header, identity):
    return header + canonical_json_bytes({"identity": asdict(identity), "purpose": KeyPurpose.BACKUP.value})


def _encode(keys):
    if not 1 <= len(keys._keys) <= _MAX_KEYS:
        raise RecoveryKeyError(KeyFailure.INVALID_STATE)
    keys._active()
    rows = []
    for ref in sorted(keys._keys):
        key = keys._checked_entry(ref)
        rows.append({"id": ref, "state": key.state.value,
                     "material": key.material.hex() if key.material is not None else None})
    return canonical_json_bytes({"keys": rows})


def _decode(identity, plaintext):
    rows = strict_json_loads(plaintext)["keys"]
    if type(rows) is not list or not 1 <= len(rows) <= _MAX_KEYS:
        raise ValueError
    keys = BackupKeySet(identity)
    seen = set()
    for row in rows:
        material = row["material"]
        if material is not None:
            if type(material) is not str or len(material) != 64 or material in seen:
                raise ValueError
            seen.add(material)
            material = bytes.fromhex(material)
        entry = _SnapshotKey(identity, row["id"], KeyState(row["state"]), material)
        if entry.key_id in keys._keys:
            raise ValueError
        keys._keys[entry.key_id] = entry
    if _encode(keys) != plaintext:
        raise ValueError
    return keys


def _seal(keys, secret):
    plaintext = _encode(keys)
    # New domain-separated scrypt salt and AES-GCM nonce on every write.
    header = _PREFIX + os.urandom(16)
    nonce, body = encrypt_message(_derive(secret, header), plaintext, _aad(header, keys._identity))
    return header + nonce + body


def _open(blob, identity, secret):
    try:
        start = len(_PREFIX) + 16
        if not start + 28 < len(blob) <= _LIMIT or not blob.startswith(_PREFIX):
            raise ValueError
        header = blob[:start]
        plaintext = decrypt_message(_derive(secret, header), blob[start:start + 12], blob[start + 12:],
                                    _aad(header, identity))
        return _decode(identity, plaintext)
    except Exception:
        raise RecoveryKeyError(KeyFailure.CORRUPT) from None
