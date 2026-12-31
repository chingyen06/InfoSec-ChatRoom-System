"""Device authentication v2 signing input and a local single-use verifier."""

from dataclasses import dataclass
from secrets import token_bytes
from threading import Lock
from time import monotonic, time
from uuid import UUID, uuid4

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from client.crypto.key_manager import serialize_public_key
from client.crypto.serialization import decode_base64, encode_base64
from client.crypto.signature import SIGNATURE_LENGTH, verify_signature
from client.device.identity import DeviceError, validate_scope
from client.domain.context import AccountScope, normalize_uuid
from client.protocol.canonical import canonical_json_bytes, strict_json_loads
from client.protocol.frame_dispatcher import TrustedKeyResolver


_DOMAIN = b"InfoSec-ChatRoom/v2/device-auth/signature\x00"
_PURPOSE = "device_auth"
_MAX_LIFETIME = 60
_MAX_BYTES = 4096


class InvalidChallenge(DeviceError):
    """Invalid, expired or unrelated device challenge."""


def _canonical_id(value, *, v4=False):
    try:
        if type(value) is str and normalize_uuid(value) == value and (not v4 or UUID(value).version == 4):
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
    server_id: str
    challenge_id: str

    def __post_init__(self):
        validate_scope(self.scope)
        _canonical_id(self.device_id)
        _canonical_id(self.connection_id, v4=True)
        _canonical_id(self.challenge_id, v4=True)
        if (type(self.server_id) is not str or not 1 <= len(self.server_id) <= 64
                or not self.server_id.strip() or not self.server_id.isprintable()):
            raise InvalidChallenge("Invalid server identifier")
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
            "version": 2,
            "purpose": _PURPOSE,
            "server_id": self.server_id,
            "account_id": self.scope.account_id,
            "device_id": self.device_id,
            "connection_id": self.connection_id,
            "challenge_id": self.challenge_id,
            "challenge": encode_base64(self.nonce),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
        })
        if len(body) > _MAX_BYTES:
            raise InvalidChallenge("Challenge too large")
        return body

    @classmethod
    def parse(cls, raw: bytes, scope: AccountScope, device_id: str, connection_id: str, *, server_id: str):
        """Reconstruct using the caller's local binding, never a scope selected by the peer."""
        if type(raw) is not bytes or len(raw) > _MAX_BYTES:
            raise InvalidChallenge("Invalid challenge encoding")
        try:
            fields = strict_json_loads(raw)
            challenge = cls(scope, device_id, connection_id, decode_base64(fields["challenge"]),
                            fields["issued_at"], fields["expires_at"], server_id, fields["challenge_id"])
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
    """Single-process verifier for one local challenge, never a server authorization.

    The verifier owns this object and supplies the actual connection binding and an
    independent resolver that returns None for unconfirmed or revoked keys.
    """

    def __init__(self, scope: AccountScope, device_id: str, connection_id: str, resolve_key: TrustedKeyResolver,
                 *, server_id: str):
        validate_scope(scope)
        self._scope = scope
        self._device_id = _canonical_id(device_id)
        self._connection_id = _canonical_id(connection_id, v4=True)
        self._resolve = resolve_key
        self._key = self._current_key()
        self._lock = Lock()
        self._used = False
        self._deadline = monotonic() + _MAX_LIFETIME
        issued_at = int(time())
        self._challenge = DeviceChallenge(scope, device_id, connection_id, token_bytes(32),
                                          issued_at, issued_at + _MAX_LIFETIME, server_id, str(uuid4()))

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
        """Reject other connections before consuming. A failed signature burns the challenge."""
        if type(connection_id) is not str or connection_id != self._connection_id:
            return False
        with self._lock:
            if self._used:
                return False
            self._used = True
        if type(signature) is not bytes or len(signature) != SIGNATURE_LENGTH or monotonic() >= self._deadline:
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
