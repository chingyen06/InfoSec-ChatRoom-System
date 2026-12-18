from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.directory import DeviceAvailability, DeviceCandidate
from client.crypto.fingerprint import generate_fingerprint
from client.crypto.key_manager import generate_ed25519_keypair, generate_x25519_keypair, serialize_public_key
from client.crypto.serialization import encode_base64
from client.device.trust import Fingerprints, PeerTrust, TrustError, TrustState, candidate_fingerprints, verify_candidate
from client.domain.context import AccountScope


def make_peer():
    x = generate_x25519_keypair()[1]
    e = generate_ed25519_keypair()[1]
    candidate = DeviceCandidate(str(uuid4()), str(uuid4()), "peer", encode_base64(serialize_public_key(x)),
                                encode_base64(serialize_public_key(e)), DeviceAvailability.ACTIVE)
    return candidate, Fingerprints(generate_fingerprint(x), generate_fingerprint(e))


def test_independent_fingerprints():
    candidate, evidence = make_peer()
    assert candidate_fingerprints(candidate) == evidence
    assert verify_candidate(candidate, evidence)
    assert not verify_candidate(candidate, None)
    assert not verify_candidate(candidate, Fingerprints(evidence.ed25519, evidence.x25519))
    other, _ = make_peer()
    for field in ("x25519_public_key", "ed25519_public_key"):
        assert not verify_candidate(replace(candidate, **{field: getattr(other, field)}), evidence)
        for bad in ("!", "A" * 42 + "B=", encode_base64(bytes(32))):
            with pytest.raises(TrustError):
                candidate_fingerprints(replace(candidate, **{field: bad}))
    with pytest.raises(TrustError):
        candidate_fingerprints(replace(candidate, device_id="invalid"))


def test_substitution_requires_new_explicit_approval():
    peer, proof = make_peer()
    initial = PeerTrust.unverified(AccountScope("https://local.test", uuid4()), peer)
    assert initial.state is TrustState.UNVERIFIED
    assert initial.observe(peer) == initial
    with pytest.raises(TrustError):
        initial.approve(replace(peer, availability=DeviceAvailability.UNKNOWN), proof)
    trusted = initial.approve(peer, proof)
    assert trusted.state is TrustState.TRUSTED
    other, other_proof = make_peer()
    changed = replace(other, user_id=peer.user_id, device_id=peer.device_id)
    with pytest.raises(TrustError):
        trusted.approve(changed, other_proof)
    conflict = trusted.observe(changed)
    assert conflict.state is TrustState.KEY_CHANGED and conflict.fingerprints == proof
    assert conflict.observe(peer) == conflict
    with pytest.raises(TrustError):
        conflict.approve(changed, proof)
    assert conflict.approve(changed, other_proof).matches(changed)
    with pytest.raises(TrustError):
        replace(trusted, fingerprints=other_proof)


def test_denial_cannot_promote_trust():
    peer, proof = make_peer()
    initial = PeerTrust.unverified(AccountScope("https://local.test", uuid4()), peer)
    with pytest.raises(TrustError):
        initial.deny(TrustState.TRUSTED)
    blocked = initial.deny(TrustState.BLOCKED)
    revoked = blocked.deny(TrustState.REVOKED)
    for record in (blocked, revoked):
        assert record.observe(peer) == record
        with pytest.raises(TrustError):
            record.approve(peer, proof)
    assert revoked.deny(TrustState.REVOKED) == revoked
    with pytest.raises(TrustError):
        revoked.deny(TrustState.BLOCKED)
