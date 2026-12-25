"""Persistent device provider for a trusted local root and a caller-supplied unlock source."""

import asyncio
from collections.abc import Callable
from dataclasses import replace
from pathlib import Path

from client.application.identity import DeviceIdentity
from client.application.provisioning import DeviceKeyMaterial
from client.crypto.signature import sign_message
from client.device._container import CorruptKeys, LockedKeys, MissingKeys, RevokedKeys, _open, _seal
from client.device._files import _read, _transaction, _write
from client.device._live import _BoundAdapter, _suspend
from client.device._possession import DeviceChallenge
from client.device._record import _generate
from client.device.identity import DeviceError, DeviceState, validate_material, validate_scope
from client.domain.context import AccountScope
from client.protocol.messaging_adapter import MessagingAdapter, TrustedKeyResolver


class SecureDeviceProvider:
    """Supply a private existing root and a thread-safe unlock callback.

    The callback runs on a worker thread and returns bytes or None when locked.
    Use a dedicated unlock secret independent of account credentials.
    """

    def __init__(self, root: Path, unlock: Callable[[AccountScope], bytes | None]):
        self._root = Path(root)
        self._unlock = unlock
        self._authenticated = None

    def _secret(self, scope):
        try:
            value = self._unlock(scope)
        except Exception:
            raise LockedKeys("Unlock unavailable") from None
        if type(value) is not bytes or not value:
            raise LockedKeys("Unlock required")
        return value

    async def provision(self, scope: AccountScope, name: str) -> DeviceKeyMaterial:
        validate_scope(scope)
        return await asyncio.to_thread(self._provision, scope, name)

    def _provision(self, scope, name):
        with _transaction(self._root, scope) as path:
            if path is not None:
                raise DeviceError("Device storage already exists")
        secret = self._secret(scope)
        record = _generate(scope, name)
        blob = _seal(record, secret)
        with _transaction(self._root, scope, create=True) as path:
            _write(path, blob, create=True)
        return record.material

    def _load(self, scope, *, identity_only):
        with _transaction(self._root, scope) as path:
            if path is None:
                return None
            blob = _read(path)
            record = _open(blob, scope, self._secret(scope))
            return record.identity if identity_only else record.material

    async def load_identity(self, scope: AccountScope) -> DeviceIdentity | None:
        return await asyncio.to_thread(self._load, scope, identity_only=True)

    async def load_material(self, scope: AccountScope) -> DeviceKeyMaterial | None:
        return await asyncio.to_thread(self._load, scope, identity_only=False)

    async def load_verification_key(self, scope: AccountScope, device_id: str):
        """Read the authenticated Ed25519 public key for historical signatures only."""
        if type(device_id) is not str:
            raise DeviceError("Invalid device identifier")

        def read_public():
            with _transaction(self._root, scope) as path:
                if path is None:
                    raise MissingKeys("Device not provisioned")
                return _open(_read(path), scope, self._secret(scope), verification_device=device_id)

        return await asyncio.to_thread(read_public)

    async def bind_device(self, material: DeviceKeyMaterial, device_id: str) -> DeviceIdentity:
        if type(material) is not DeviceKeyMaterial:
            raise DeviceError("Invalid device material")
        validate_material(material.scope, material)
        try:
            identity = DeviceIdentity(material.scope, device_id, material.x25519_key_ref, material.ed25519_key_ref)
        except ValueError:
            raise DeviceError("Invalid device identifier") from None
        return await asyncio.to_thread(self._bind, material, identity)

    def _bind(self, material, identity):
        scope = material.scope
        with _transaction(self._root, scope) as path:
            if path is None:
                raise MissingKeys("Device not provisioned")
            secret = self._secret(scope)
            record = _open(_read(path), scope, secret)
            if record.material != material:
                raise DeviceError("Device material mismatch")
            if record.identity == identity:
                return identity
            record.state.require_transition(DeviceState.BOUND)
            bound = replace(record, identity=identity, state=DeviceState.BOUND)
            _write(path, _seal(bound, secret))
            return identity

    async def revoke(self, identity: DeviceIdentity) -> None:
        """Retire live adapters in this process and persist an explicit local revocation."""
        await asyncio.to_thread(self._retire, identity, persist=True)

    async def suspend(self, identity: DeviceIdentity) -> None:
        """Retire live uses on a server hint without persisting a local decision."""
        await asyncio.to_thread(self._retire, identity, persist=False)

    def _retire(self, identity, *, persist):
        if type(identity) is not DeviceIdentity:
            raise DeviceError("Invalid device identity")
        try:
            if persist:
                return self._with_binding(identity, revoke=True)
            with _transaction(self._root, identity.scope):
                _suspend(self._root, identity)
        except DeviceError:
            # A missing lock or failed write must not leave live signing handles usable.
            _suspend(self._root, identity)
            raise

    async def create_adapter(self, identity: DeviceIdentity, resolve_key: TrustedKeyResolver) -> MessagingAdapter:
        if not callable(resolve_key):
            raise DeviceError("Trusted key resolver required")
        return await asyncio.to_thread(self._with_binding, identity, revoke=False, resolver=resolve_key)

    async def sign_device_challenge(self, identity: DeviceIdentity, raw: bytes, *, connection_id: str,
                                    server_id: str) -> bytes:
        """Sign canonical auth_challenge data for a locally configured server and current connection."""
        if type(identity) is not DeviceIdentity:
            raise DeviceError("Invalid device identity")
        challenge = DeviceChallenge.parse(raw, identity.scope, identity.device_id, connection_id, server_id=server_id)
        return await asyncio.to_thread(self._with_binding, identity, revoke=False, challenge=challenge)

    def recovery_endpoint(self, context, peer_device, authority, *, current):
        """Pin this authenticated login and both devices for a recovery operation on a worker."""
        from client.device._recovery_endpoint import RecoveryEndpoint
        return RecoveryEndpoint(self, context, peer_device, authority, current)

    def _with_binding(self, identity, *, revoke, resolver=None, challenge=None):
        if type(identity) is not DeviceIdentity:
            raise DeviceError("Invalid device identity")
        scope = identity.scope
        with _transaction(self._root, scope) as path:
            if revoke:
                _suspend(self._root, identity)
            if path is None:
                raise MissingKeys("Device not provisioned")
            secret = self._secret(scope)
            record = _open(_read(path), scope, secret, already_revoked=identity if revoke else None)
            if record is None:
                return
            if record.identity != identity:
                raise DeviceError("Device binding mismatch")
            if revoke:
                record.state.require_transition(DeviceState.REVOKED)
                _write(path, _seal(record, secret, revoked=True))
                return
            if challenge is not None:
                # Recheck expiry after waiting for the file lock and unlocking the key.
                if (type(challenge) is not DeviceChallenge or challenge.scope != scope
                        or challenge.device_id != identity.device_id):
                    raise DeviceError("Device challenge mismatch")
                return sign_message(record.e_key, challenge.signing_input())
            return _BoundAdapter(path, identity, record.e_key, resolver)
