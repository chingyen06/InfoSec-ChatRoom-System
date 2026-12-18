"""Local possession proof draft pending Member 1 agreement. No transport or login handling."""

from dataclasses import dataclass
from secrets import token_bytes
from threading import Lock
from time import monotonic, time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from client.crypto.key_manager import serialize_public_key
from client.crypto.serialization import decode_base64, encode_base64
from client.crypto.signature import verify_signature
from client.device.identity import DeviceError, validate_scope
from client.domain.context import AccountScope, normalize_uuid
from client.protocol.canonical import canonical_json_bytes, strict_json_loads
from client.protocol.frame_dispatcher import TrustedKeyResolver


_DOMAIN = b"InfoSec-ChatRoom/draft/device-possession/v1\x00"
_PURPOSE = "websocket-device-binding"
_MAX_LIFETIME = 60
_MAX_BYTES = 4096


class InvalidChallenge(DeviceError):
    """Invalid, expired or unrelated device challenge."""


def _canonical_id(value):
    try:
        if type(value) is str and normalize_uuid(value) == value:
            return value
    except ValueError:
        pass
    raise InvalidChallenge("Invalid challenge identifier")


@dataclass(frozen=True, slots=True, repr=False)
class DeviceChallenge:
    scope: AccountScope
    device_id: str
    connection_id: str
    nonce: bytes
    issued_at: int
    expires_at: int

    def __post_init__(self):
        validate_scope(self.scope)
        _canonical_id(self.device_id)
        _canonical_id(self.connection_id)
        if type(self.nonce) is not bytes or len(self.nonce) != 32:
            raise InvalidChallenge("Invalid challenge nonce")
        if (type(self.issued_at) is not int or type(self.expires_at) is not int
                or self.issued_at < 0 or not 0 < self.expires_at - self.issued_at <= _MAX_LIFETIME):
            raise InvalidChallenge("Invalid challenge lifetime")

    def require_current(self):
        if not self.issued_at <= time() < self.expires_at:
            raise InvalidChallenge("Challenge is outside its validity period")

    def encode(self) -> bytes:
        body = canonical_json_bytes({
            "version": 1,
            "purpose": _PURPOSE,
            "server_url": self.scope.server_url,
            "account_id": self.scope.account_id,
            "device_id": self.device_id,
            "connection_id": self.connection_id,
            "nonce": encode_base64(self.nonce),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        })
        if len(body) > _MAX_BYTES:
            raise InvalidChallenge("Challenge too large")
        return body

    @classmethod
    def parse(cls, raw: bytes, scope: AccountScope, device_id: str, connection_id: str):
        """Reconstruct using the caller's local binding, never a scope selected by the peer."""
        if type(raw) is not bytes or len(raw) > _MAX_BYTES:
            raise InvalidChallenge("Invalid challenge encoding")
        try:
            fields = strict_json_loads(raw)
            challenge = cls(scope, device_id, connection_id, decode_base64(fields["nonce"]),
                            fields["issued_at"], fields["expires_at"])
            if raw != challenge.encode():
                raise InvalidChallenge("Noncanonical or mismatched challenge")
        except (KeyError, ValueError, TypeError):
            raise InvalidChallenge("Invalid challenge encoding") from None
        challenge.require_current()
        return challenge

    def signing_input(self) -> bytes:
        self.require_current()
        return _DOMAIN + self.encode()


class PendingDeviceProof:
    """Single-process verifier for one local draft challenge, never a server authorization.

    The verifier owns this object and supplies the actual connection binding and an
    independent resolver that returns None for unconfirmed or revoked keys.
    """

    def __init__(self, scope: AccountScope, device_id: str, connection_id: str, resolve_key: TrustedKeyResolver):
        validate_scope(scope)
        self._scope = scope
        self._device_id = _canonical_id(device_id)
        self._connection_id = _canonical_id(connection_id)
        self._resolve = resolve_key
        self._key = self._current_key()
        self._lock = Lock()
        self._used = False
        self._deadline = monotonic() + _MAX_LIFETIME
        issued_at = int(time())
        self._challenge = DeviceChallenge(scope, device_id, connection_id, token_bytes(32),
                                          issued_at, issued_at + _MAX_LIFETIME)

    def _current_key(self) -> Ed25519PublicKey:
        try:
            key = self._resolve(self._scope, self._scope.account_id, self._device_id)
        except Exception:
            raise InvalidChallenge("Device key unavailable") from None
        if not isinstance(key, Ed25519PublicKey):
            raise InvalidChallenge("Device key unavailable")
        return key

    @property
    def challenge_bytes(self) -> bytes:
        return self._challenge.encode()

    def consume(self, signature: bytes, *, connection_id: str) -> bool:
        """Consume even a failed attempt. Only the originally issued bytes can be verified."""
        with self._lock:
            if self._used:
                return False
            self._used = True
        if (type(connection_id) is not str or connection_id != self._connection_id
                or type(signature) is not bytes or monotonic() >= self._deadline):
            return False
        try:
            if not verify_signature(self._key, self._challenge.signing_input(), signature):
                return False
            if serialize_public_key(self._current_key()) != serialize_public_key(self._key):
                return False
            self._challenge.require_current()
            return monotonic() < self._deadline
        except InvalidChallenge:
            return False
