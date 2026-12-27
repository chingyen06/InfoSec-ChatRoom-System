"""Peer identity checks. Compare both fingerprints through an independent channel."""

from dataclasses import dataclass, replace
from enum import StrEnum

from client.application.directory import DeviceAvailability, DeviceCandidate
from client.crypto.fingerprint import generate_fingerprint, verify_fingerprint
from client.crypto.key_manager import deserialize_ed25519_public_key, deserialize_x25519_public_key
from client.crypto.serialization import decode_base64
from client.device.identity import DeviceError, validate_scope
from client.domain.context import AccountScope, normalize_uuid


class TrustError(DeviceError):
    """A local trust decision or its evidence is unavailable or invalid."""


def peer_id(user_id: str, device_id: str) -> tuple[str, str]:
    try:
        for value in (user_id, device_id):
            if type(value) is not str or normalize_uuid(value) != value:
                raise ValueError
    except ValueError:
        raise TrustError("Invalid peer identifier") from None
    return user_id, device_id


def _public_keys(x_value, e_value):
    try:
        if any(type(value) is not str or len(value) != 44 for value in (x_value, e_value)):
            raise ValueError
        x, e = decode_base64(x_value), decode_base64(e_value)
        if x == e or bytes(32) in (x, e):
            raise ValueError
        return deserialize_x25519_public_key(x), deserialize_ed25519_public_key(e)
    except (TypeError, ValueError):
        raise TrustError("Invalid peer public keys") from None


@dataclass(frozen=True, slots=True)
class Fingerprints:
    x25519: str
    ed25519: str


def candidate_fingerprints(candidate: DeviceCandidate) -> Fingerprints:
    """For display only. A server-provided value cannot authorize its own keys."""
    if type(candidate) is not DeviceCandidate:
        raise TrustError("Invalid device candidate")
    peer_id(candidate.user_id, candidate.device_id)
    x, e = _public_keys(candidate.x25519_public_key, candidate.ed25519_public_key)
    return Fingerprints(generate_fingerprint(x), generate_fingerprint(e))


def verify_candidate(candidate: DeviceCandidate, expected: Fingerprints) -> bool:
    if type(candidate) is not DeviceCandidate or type(expected) is not Fingerprints:
        return False
    if type(expected.x25519) is not str or type(expected.ed25519) is not str:
        return False
    peer_id(candidate.user_id, candidate.device_id)
    x, e = _public_keys(candidate.x25519_public_key, candidate.ed25519_public_key)
    return verify_fingerprint(x, expected.x25519) and verify_fingerprint(e, expected.ed25519)


class TrustState(StrEnum):
    UNVERIFIED = "unverified"
    TRUSTED = "trusted"
    KEY_CHANGED = "key_changed"
    BLOCKED = "blocked"
    REVOKED = "revoked"


@dataclass(frozen=True, slots=True, repr=False)
class PeerTrust:
    scope: AccountScope
    user_id: str
    device_id: str
    x25519_public_key: str
    ed25519_public_key: str
    fingerprints: Fingerprints
    state: TrustState
    revision: int
    username: str | None = None

    def __post_init__(self):
        validate_scope(self.scope)
        peer_id(self.user_id, self.device_id)
        if self.username is not None and (type(self.username) is not str or not 1 <= len(self.username) <= 64):
            raise TrustError("Invalid peer username")
        if (type(self.state) is not TrustState or type(self.revision) is not int or self.revision < 1
                or type(self.fingerprints) is not Fingerprints):
            raise TrustError("Invalid trust record")
        x, e = _public_keys(self.x25519_public_key, self.ed25519_public_key)
        if self.fingerprints != Fingerprints(generate_fingerprint(x), generate_fingerprint(e)):
            raise TrustError("Inconsistent peer fingerprints")

    @classmethod
    def unverified(cls, scope, candidate):
        fingerprints = candidate_fingerprints(candidate)
        return cls(scope, candidate.user_id, candidate.device_id, candidate.x25519_public_key,
                   candidate.ed25519_public_key, fingerprints, TrustState.UNVERIFIED, 1, candidate.username)

    def matches(self, candidate):
        return (type(candidate) is DeviceCandidate and candidate.user_id == self.user_id
                and candidate.username == self.username
                and candidate.device_id == self.device_id and candidate.x25519_public_key == self.x25519_public_key
                and candidate.ed25519_public_key == self.ed25519_public_key)

    def observe(self, candidate):
        """Keep the pinned keys on substitution, including an X25519-only change."""
        if (type(candidate) is not DeviceCandidate
                or (candidate.user_id, candidate.device_id) != (self.user_id, self.device_id)):
            raise TrustError("Wrong peer")
        if self.state is TrustState.TRUSTED and not self.matches(candidate):
            # The server's name is not evidence, so an unnamed record never adopts
            # it. With unchanged keys, ask for confirmation, not a key change.
            state = TrustState.UNVERIFIED if self._matches_unnamed(candidate) else TrustState.KEY_CHANGED
        elif self.needs_name and not self._matches_unnamed(candidate):
            state = TrustState.KEY_CHANGED
        else:
            return self
        return replace(self, state=state, revision=self.revision + 1)

    @property
    def needs_name(self):
        """Approved before usernames were pinned; unusable until confirmed again."""
        return self.state is TrustState.UNVERIFIED and self.username is None

    def _matches_unnamed(self, candidate):
        return self.username is None and self.matches(replace(candidate, username=None))

    def approve(self, candidate, expected: Fingerprints):
        if (self.state not in (TrustState.UNVERIFIED, TrustState.KEY_CHANGED)
                or type(candidate) is not DeviceCandidate or candidate.availability is not DeviceAvailability.ACTIVE
                or (candidate.user_id, candidate.device_id) != (self.user_id, self.device_id)
                or (self.username is not None and self.username != candidate.username)
                or not verify_candidate(candidate, expected)):
            raise TrustError("Peer approval rejected")
        return replace(self, username=candidate.username, x25519_public_key=candidate.x25519_public_key,
                       ed25519_public_key=candidate.ed25519_public_key, fingerprints=candidate_fingerprints(candidate),
                       state=TrustState.TRUSTED, revision=self.revision + 1)

    def deny(self, state: TrustState):
        if state is not TrustState.BLOCKED and state is not TrustState.REVOKED:
            raise TrustError("Invalid trust decision")
        if self.state is state:
            return self
        if self.state is TrustState.REVOKED:
            raise TrustError("Revoked device")
        return replace(self, state=state, revision=self.revision + 1)
