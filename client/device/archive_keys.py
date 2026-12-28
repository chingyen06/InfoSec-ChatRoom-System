"""Archive roots are unlocked separately and never leave the local device."""

import os
import secrets
from dataclasses import asdict
from time import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from client.crypto.encryption import decrypt_message, encrypt_message
from client.device._container import MissingKeys, _derive, _open
from client.device._files import _read, _transaction, _write
from client.device._live import _Binding, _generation
from client.device.identity import DeviceError
from client.protocol.canonical import canonical_json_bytes, strict_json_loads


RETENTION = 30 * 24 * 60 * 60
_DOMAIN = b"InfoSec-ChatRoom/archive-keys/v1\x00"
_LIMIT = 32768
_MAX_ROOTS = 128


class ArchiveError(DeviceError):
    """Fixed errors only. Do not echo input or credential values."""


class ArchiveOmitted(ArchiveError):
    """This one copy may no longer be used. Bulk work keeps its envelope and continues.

    Never raise this for a failed authentication, a conflict or a locked archive.
    """


class ArchiveKeyGone(ArchiveOmitted):
    """The key was rotated out, revoked or never belonged to this archive."""


def _encode(active, keys):
    return canonical_json_bytes({"active": active, "roots": [
        {"id": ref, "key": key.hex(), "until": until} for ref, (key, until) in sorted(keys.items())
    ]})


def _decode(raw):
    fields = strict_json_loads(raw)
    active, rows = fields["active"], fields["roots"]
    if type(rows) is not list or len(rows) > _MAX_ROOTS:
        raise ValueError
    keys = {}
    for row in rows:
        ref, key, until = row["id"], bytes.fromhex(row["key"]), row["until"]
        if (type(ref) is not str or len(ref) != 32 or bytes.fromhex(ref).hex() != ref or ref in keys
                or len(key) != 32 or any(old == key for old, _ in keys.values())
                or type(until) is not int or until < 0 or (until == 0) != (ref == active)):
            raise ValueError
        keys[ref] = key, until
    if (keys and active not in keys) or (not keys and active is not None) or _encode(active, keys) != raw:
        raise ValueError
    return active, keys


class ArchiveGrant:
    """One device, login, unlock generation and local archive decision."""

    def __init__(self, context, binding, paths, current, active, keys, capture):
        self.context, self._binding, self._current = context, binding, current
        self._files = tuple((p, _generation(p)) for p in paths)
        self.active, self._keys, self.capture = active, keys, capture

    def close(self):
        self._binding.stopped.set()
        self._keys.clear()

    def check(self):
        try:
            if (not self._binding.stopped.is_set() and self._current() is True
                    and all(_generation(path) == generation for path, generation in self._files)):
                return
        except Exception:
            pass
        self.close()
        raise ArchiveError("Archive locked")

    def _derive_record(self, ref, salt, aad, *, writing):
        self.check()
        key, until = self._keys.get(ref, (None, 0))
        if not writing and (key is None or until and int(time()) >= until):
            self.check()  # Locking clears the keys, and a locked archive must stop the whole operation.
            raise ArchiveKeyGone("Archive key unavailable")
        if key is None or writing and (not self.capture or ref != self.active) or len(salt) != 32:
            raise ArchiveError("Archive key unavailable")
        # A fresh 256-bit salt per seal gives each derived AES key one encryption.
        return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=aad).derive(key)


def open_archive(access, context, secret, action, authorized):
    """Run on a storage worker. Every unlock authenticates the existing device vault."""
    try:
        if (action not in ("create", "enable", "read", "rotate", "revoke")
                or type(secret) is not bytes or not 12 <= len(secret) <= 1024 or not context.device_id):
            raise ValueError
        scope = context.scope
        token = access.token_for(context)
        source = access.unlock_source_for(context)

        def current():
            return token is not None and access.token_for(context) is token and authorized() is True

        def guard():
            if not current():
                raise ArchiveError("Archive locked")

        guard()
        with _transaction(access.root, scope) as device_path:
            guard()
            unlock = source(scope)
            if not unlock or secrets.compare_digest(secret, unlock):
                raise ValueError
            identity = _open(_read(device_path), scope, unlock).identity
            if identity is None or identity.device_id != context.device_id:
                raise ValueError
            path = device_path.with_name("archive.v1")
            aad = _DOMAIN + canonical_json_bytes(asdict(identity))
            try:
                blob = _read(path, limit=_LIMIT)
            except MissingKeys:
                if action != "create":
                    raise
                blob = None
            active, keys = None, {}
            if blob is not None:
                if len(blob) <= 44:
                    raise ValueError
                wrapping = _derive(secret, _DOMAIN + blob[:16])
                active, keys = _decode(decrypt_message(wrapping, blob[16:28], blob[28:], aad))
            if (active is None) != (action == "create"):
                raise ValueError
            now = int(time())
            live = {k: pair for k, pair in keys.items() if not pair[1] or pair[1] > now}
            if action == "revoke":
                active, live = None, {}
            elif action in ("create", "rotate"):
                if active:
                    live[active] = live[active][0], now + RETENTION
                active, key = secrets.token_hex(16), secrets.token_bytes(32)
                if active in keys or len(live) >= _MAX_ROOTS or any(k == key for k, _ in keys.values()):
                    raise ValueError
                live[active] = key, 0
            if live != keys:
                salt = os.urandom(16)
                nonce, body = encrypt_message(_derive(secret, _DOMAIN + salt), _encode(active, live), aad)
                _write(path, salt + nonce + body, create=blob is None, limit=_LIMIT, guard=guard)
            guard()
            if action != "revoke":
                return ArchiveGrant(context, _Binding(access.root, identity), (device_path, path), current,
                                    active, live, action in ("create", "enable"))
    except Exception:
        raise ArchiveError("Archive unavailable") from None
