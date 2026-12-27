"""Canonical offline recovery messages. No identity, archive or backup secrets."""

from dataclasses import asdict, dataclass
from hashlib import sha256
from time import time
from uuid import UUID

from client.crypto.serialization import decode_base64, encode_base64
from client.crypto.signature import verify_signature
from client.device.backup_keys import KeyPurpose
from client.device.trust import Fingerprints
from client.domain.context import AccountScope
from client.protocol.canonical import canonical_json_bytes, strict_json_loads
from client.recovery.adapters.local_storage import validate_backup_ref
from client.recovery.errors import AuthorizationRequiredError
from client.recovery.models import RecoveryMode, RecoveryRequest, RecoveryRequestStatus


_DOMAIN = "InfoSec-ChatRoom/recovery/v1"
_TARGET = b"InfoSec-ChatRoom/recovery/v1/target-possession\x00"
_SOURCE = b"InfoSec-ChatRoom/recovery/v1/source-grant\x00"
MAX_LIFETIME = 300
MAX_WIRE = 16384


def require(valid):
    if not valid:
        raise AuthorizationRequiredError("Recovery authorization unavailable")


def digest(raw):
    return sha256(raw).hexdigest()


def _identifier(text):
    require(type(text) is str and len(text) == 36 and str(UUID(text)) == text and UUID(text).int != 0)


def _hex(text, size):
    require(type(text) is str and len(text) == size and bytes.fromhex(text).hex() == text)


@dataclass(frozen=True, slots=True)
class RecoveryAuthority:
    """Independent local enrollment shared out of band. Never learned from a grant."""

    scope: AccountScope
    authority_id: str
    source_device: str
    fingerprints: Fingerprints

    def __post_init__(self):
        require(type(self.scope) is AccountScope and type(self.fingerprints) is Fingerprints)
        _identifier(self.authority_id)
        _identifier(self.source_device)
        _hex(self.fingerprints.x25519, 64)
        _hex(self.fingerprints.ed25519, 64)


@dataclass(frozen=True, slots=True)
class RecoveryTerms:
    scope: AccountScope
    server_id: str
    request_id: str
    grant_id: str
    source_device: str
    target_device: str
    source: Fingerprints
    target: Fingerprints
    authority_id: str
    backup_ref: str
    backup_id: str
    backup_digest: str
    backup_key: str
    archive_keys: tuple[str, ...]
    challenge: bytes
    issued: int
    expires: int

    def __post_init__(self):
        require(type(self.scope) is AccountScope and len(self.scope.server_url) <= 2048)
        require(type(self.server_id) is str and 1 <= len(self.server_id) <= 64
                and self.server_id.strip() and self.server_id.isprintable())
        for identifier in (self.scope.account_id, self.request_id, self.grant_id, self.source_device,
                           self.target_device, self.backup_id, self.authority_id):
            _identifier(identifier)
        require(UUID(self.request_id).version == UUID(self.grant_id).version == 4)
        require(self.source_device != self.target_device and self.request_id != self.grant_id)
        for pins in (self.source, self.target):
            require(type(pins) is Fingerprints)
            _hex(pins.x25519, 64)
            _hex(pins.ed25519, 64)
        require(self.source.x25519 != self.target.x25519 and self.source.ed25519 != self.target.ed25519)
        validate_backup_ref(self.backup_ref)
        _hex(self.backup_digest, 64)
        _hex(self.backup_key, 32)
        require(type(self.archive_keys) is tuple and len(self.archive_keys) <= 128)
        for key in self.archive_keys:
            _hex(key, 32)
        require(tuple(sorted(set(self.archive_keys))) == self.archive_keys and self.backup_key not in self.archive_keys)
        require(type(self.challenge) is bytes and len(self.challenge) == 32 and self.challenge != bytes(32))
        require(type(self.issued) is type(self.expires) is int and self.issued > 0
                and 0 < self.expires - self.issued <= MAX_LIFETIME)

    def check(self, request, status):
        require(type(request) is RecoveryRequest and type(request.request_id) is UUID and type(request.account_id) is UUID
                and request.mode is RecoveryMode.CROSS_DEVICE
                and request.status is status and str(request.request_id) == self.request_id
                and str(request.account_id) == self.scope.account_id and request.backup_ref == self.backup_ref
                and request.target_device_id == self.target_device and self.issued <= time() < self.expires)
        if status is RecoveryRequestStatus.PENDING_AUTH:
            require(request.authorization_ref is None)

    def payload(self):
        data = asdict(self)
        data.update(domain=_DOMAIN, version=1, purpose="single-backup-restore",
                    challenge=encode_base64(self.challenge), archive_keys=list(self.archive_keys),
                    backup_purpose=KeyPurpose.BACKUP.value, archive_purpose=KeyPurpose.ARCHIVE.value)
        return data

    def encode(self):
        return canonical_json_bytes(self.payload())

    def target_input(self):
        return _TARGET + self.encode()

    def source_input(self, target_signature):
        return _SOURCE + self.proof(target_signature)

    def proof(self, target_signature):
        require(type(target_signature) is bytes and len(target_signature) == 64)
        return canonical_json_bytes({"terms": self.payload(), "target_signature": encode_base64(target_signature)})

    def grant(self, target_signature, signature):
        require(type(signature) is bytes and len(signature) == 64)
        return canonical_json_bytes({"terms": self.payload(), "target_signature": encode_base64(target_signature),
                                     "source_signature": encode_base64(signature)})

    @classmethod
    def parse(cls, raw):
        try:
            obj = _load(raw)
            fields = {k: v for k, v in obj.items() if k in cls.__dataclass_fields__}
            fields.update(scope=AccountScope(**obj["scope"]), source=Fingerprints(**obj["source"]),
                          target=Fingerprints(**obj["target"]), challenge=decode_base64(obj["challenge"]),
                          archive_keys=tuple(obj["archive_keys"]))
            terms = cls(**fields)
            require(terms.encode() == raw)
            return terms
        except Exception:
            raise AuthorizationRequiredError("Invalid recovery terms") from None

    def verify_proof(self, raw, target_key):
        try:
            signature = decode_base64(_load(raw)["target_signature"])
            require(self.proof(signature) == raw and verify_signature(target_key, self.target_input(), signature))
            return signature
        except Exception:
            raise AuthorizationRequiredError("Invalid target proof") from None

    def verify_grant(self, raw, target_key, source_key):
        try:
            data = _load(raw)
            target = decode_base64(data["target_signature"])
            source = decode_base64(data["source_signature"])
            require(self.grant(target, source) == raw)
            require(verify_signature(target_key, self.target_input(), target))
            require(verify_signature(source_key, self.source_input(target), source))
            return self.proof(target)
        except Exception:
            raise AuthorizationRequiredError("Invalid recovery grant") from None


def _load(raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_WIRE)
    return strict_json_loads(raw)
