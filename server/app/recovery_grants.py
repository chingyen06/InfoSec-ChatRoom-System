import hashlib
from dataclasses import dataclass
from typing import Annotated, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from pydantic import BaseModel, ConfigDict, Field, model_validator

from app.device_auth import canonical_json_bytes
from app.models import Device
from app.validation import CanonicalUUID, StrictInt, StrictStr, UUIDv4, decode_base64, strict_json_loads

MAX_WIRE_BYTES = 16 * 1024
MAX_SNAPSHOT_BYTES = 10 * 1024 * 1024
MAX_LIFETIME_SECONDS = 300
CHALLENGE_BYTES = 32
SIGNATURE_BYTES = 64
WRAPPED_KEY_BYTES = 32
HPKE_OVERHEAD_BYTES = 48

TARGET_DOMAIN = b"InfoSec-ChatRoom/recovery/v1/target-possession\x00"
SOURCE_DOMAIN = b"InfoSec-ChatRoom/recovery/v1/source-grant\x00"
PACKET_DOMAIN = b"InfoSec-ChatRoom/transfer/v1/signature\x00"
FINGERPRINT_DOMAIN = b"InfoSec-ChatRoom/v1/public-key-fingerprint\x00"
PACKET_VERSION = 1
PACKET_SUITE = "0020/0001/0001"

Hex16Bytes = Annotated[StrictStr, Field(pattern="^[0-9a-f]{32}$")]
Hex32Bytes = Annotated[StrictStr, Field(pattern="^[0-9a-f]{64}$")]


def sha256_hex(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def key_fingerprint(algorithm: bytes, public_key: bytes) -> str:
    """與 client/crypto/fingerprint.py 相同的公鑰指紋。"""
    return sha256_hex(FINGERPRINT_DOMAIN + algorithm + b"\x00" + public_key)


def _load_object(raw: bytes) -> dict:
    data = strict_json_loads(raw.decode("ascii"))
    if type(data) is not dict:
        raise ValueError("must be a JSON object")
    return data


def _verify_signature(device: Device, signature: bytes, message: bytes) -> None:
    public_key = decode_base64(device.ed25519_public_key, "ed25519_public_key")
    try:
        Ed25519PublicKey.from_public_bytes(public_key).verify(signature, message)
    except InvalidSignature:
        raise ValueError("invalid signature") from None


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ScopeTerms(_Strict):
    server_url: StrictStr = Field(min_length=1, max_length=2048)
    account_id: CanonicalUUID


class FingerprintTerms(_Strict):
    x25519: Hex32Bytes
    ed25519: Hex32Bytes

    def matches(self, device: Device) -> bool:
        x25519 = decode_base64(device.x25519_public_key, "x25519_public_key")
        ed25519 = decode_base64(device.ed25519_public_key, "ed25519_public_key")
        return self.x25519 == key_fingerprint(b"X25519", x25519) and self.ed25519 == key_fingerprint(
            b"Ed25519", ed25519
        )


class RecoveryTerms(_Strict):
    """Member 3 `RecoveryTerms.payload()`。"""

    domain: Literal["InfoSec-ChatRoom/recovery/v1"]
    version: StrictInt = Field(ge=1, le=1)
    purpose: Literal["single-backup-restore"]
    backup_purpose: Literal["backup-snapshot"]
    archive_purpose: Literal["archive"]
    scope: ScopeTerms
    server_id: StrictStr = Field(min_length=1, max_length=64)
    request_id: UUIDv4
    grant_id: UUIDv4
    source_device: CanonicalUUID
    target_device: CanonicalUUID
    source: FingerprintTerms
    target: FingerprintTerms
    authority_id: CanonicalUUID
    backup_ref: StrictStr = Field(pattern=r"^[a-z0-9_-][a-z0-9._-]{0,127}$")
    backup_id: CanonicalUUID
    backup_digest: Hex32Bytes
    backup_key: Hex16Bytes
    archive_keys: list[Hex16Bytes] = Field(max_length=1)
    challenge: StrictStr
    issued: StrictInt = Field(gt=0)
    expires: StrictInt

    @model_validator(mode="after")
    def _check_terms(self) -> "RecoveryTerms":
        challenge = decode_base64(self.challenge, "challenge")
        if len(challenge) != CHALLENGE_BYTES or challenge == bytes(CHALLENGE_BYTES):
            raise ValueError("invalid challenge")
        if self.source_device == self.target_device or self.request_id == self.grant_id:
            raise ValueError("identifiers must differ")
        if self.source.x25519 == self.target.x25519 or self.source.ed25519 == self.target.ed25519:
            raise ValueError("device keys must differ")
        if self.backup_key in self.archive_keys:
            raise ValueError("key identifiers must differ")
        if not 0 < self.expires - self.issued <= MAX_LIFETIME_SECONDS:
            raise ValueError("invalid lifetime")
        return self


@dataclass(frozen=True)
class Delivery:
    grant: bytes
    packet: bytes
    snapshot: bytes

    @property
    def size(self) -> int:
        return len(self.grant) + len(self.packet) + len(self.snapshot)

    @property
    def content_digest(self) -> str:
        return sha256_hex("".join(map(sha256_hex, (self.grant, self.packet, self.snapshot))).encode("ascii"))


class SignedGrant:
    """雙方簽署的授權；`parse` 只檢查格式，`verify` 以已登記公鑰驗證身分、簽章與封裝。"""

    def __init__(self, raw: bytes, terms: RecoveryTerms, data: dict):
        self.terms = terms
        self.ref = sha256_hex(raw)
        self._data = data

    @classmethod
    def parse(cls, raw: bytes) -> "SignedGrant":
        try:
            data = _load_object(raw)
            if set(data) != {"terms", "target_signature", "source_signature"} or canonical_json_bytes(data) != raw:
                raise ValueError("grant must be canonical")
            return cls(raw, RecoveryTerms.model_validate(data["terms"]), data)
        except (ValueError, RecursionError):
            raise ValueError("invalid grant") from None

    def verify(self, delivery: Delivery, source: Device, target: Device) -> None:
        """任一簽章、指紋、摘要或封裝 metadata 不符即拋出 ValueError。"""
        self._verify_signatures(source, target)
        if sha256_hex(delivery.snapshot) != self.terms.backup_digest:
            raise ValueError("snapshot digest mismatch")
        self._verify_packet(delivery.packet, source)

    def _verify_signatures(self, source: Device, target: Device) -> None:
        if not self.terms.source.matches(source) or not self.terms.target.matches(target):
            raise ValueError("device fingerprint mismatch")
        terms = self._data["terms"]
        target_signature = decode_base64(self._data["target_signature"], "target_signature")
        source_signature = decode_base64(self._data["source_signature"], "source_signature")
        proof = canonical_json_bytes({"terms": terms, "target_signature": self._data["target_signature"]})
        _verify_signature(target, target_signature, TARGET_DOMAIN + canonical_json_bytes(terms))
        _verify_signature(source, source_signature, SOURCE_DOMAIN + proof)

    def _verify_packet(self, raw: bytes, source: Device) -> None:
        try:
            packet = _load_object(raw)
            ciphertext = decode_base64(packet["ciphertext"], "ciphertext")
            signature = decode_base64(packet["signature"], "signature")
        except (KeyError, ValueError, RecursionError):
            raise ValueError("invalid packet") from None
        metadata = {
            "version": PACKET_VERSION,
            "suite": PACKET_SUITE,
            "terms": self._data["terms"],
            "grant": self.ref,
        }
        body = {"metadata": metadata, "ciphertext": packet["ciphertext"]}
        if canonical_json_bytes({**body, "signature": packet["signature"]}) != raw:
            raise ValueError("packet metadata mismatch")
        wrapped_keys = 1 + len(self.terms.archive_keys)
        if len(ciphertext) != HPKE_OVERHEAD_BYTES + WRAPPED_KEY_BYTES * wrapped_keys:
            raise ValueError("invalid packet length")
        if len(signature) != SIGNATURE_BYTES:
            raise ValueError("invalid signature")
        _verify_signature(source, signature, PACKET_DOMAIN + canonical_json_bytes(body))
