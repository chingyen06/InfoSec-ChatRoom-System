import asyncio
import os
from dataclasses import replace
from uuid import uuid4

import pytest

from client.device._files import _directory
from client.device.identity import DeviceError
from client.device.trust import TrustError, TrustState
from client.device.trust_store import TrustStore
from client.domain.context import AccountScope
from tests.device.test_trust import make_peer


@pytest.fixture
def vault(vault_root):
    scope = AccountScope("https://local.test", uuid4())
    secret = os.urandom(32)
    store = TrustStore(vault_root, scope, lambda _: secret)
    asyncio.run(store.initialize())
    return store, secret, _directory(vault_root, scope, trust=True) / "trust.v1"


def test_pinned_username_cannot_move_between_trusted_accounts(vault, vault_root):
    store, secret, path = vault
    b, b_proof = make_peer()
    c, c_proof = make_peer()
    b = replace(b, username="bob")
    c = replace(c, username="carol")
    for candidate, proof in ((b, b_proof), (c, c_proof)):
        asyncio.run(store.approve(candidate, proof))
    restarted = TrustStore(vault_root, store.scope, lambda _: secret)
    assert b"carol" not in path.read_bytes()
    assert asyncio.run(restarted.lookup(b.user_id, b.device_id)).username == "bob"
    extra, extra_proof = make_peer()
    with pytest.raises(TrustError):
        asyncio.run(restarted.approve(replace(extra, username="bob"), extra_proof))
    asyncio.run(restarted.approve(replace(extra, username="bob", user_id=b.user_id), extra_proof))
    impostor = replace(c, username="bob")
    changed = restarted._confirm(impostor, None)
    assert changed.state is TrustState.KEY_CHANGED
    with pytest.raises(TrustError):
        asyncio.run(restarted.approve(impostor, c_proof, revision=changed.revision))
    assert restarted._confirm(b, None).state is TrustState.TRUSTED


def test_old_unnamed_record_requires_fresh_evidence(vault):
    store, _, _ = vault
    peer, proof = make_peer()
    asyncio.run(store.approve(peer, proof))
    named = replace(peer, username="bob")
    pending = store._confirm(named, None)
    # The keys did not change, but the server's name alone never restores trust.
    assert pending.state is TrustState.UNVERIFIED and pending.needs_name and pending.username is None
    assert store._confirm(named, None) == pending
    with pytest.raises(TrustError):
        asyncio.run(store.approve(named, make_peer()[1], revision=pending.revision))
    bound = asyncio.run(store.approve(named, proof, revision=pending.revision))
    assert bound.username == "bob" and not bound.needs_name and not bound.matches(peer)


@pytest.mark.parametrize("asked_first", [False, True])
def test_old_unnamed_record_still_reports_changed_keys(vault, asked_first):
    store, _, _ = vault
    peer, proof = make_peer()
    asyncio.run(store.approve(peer, proof))
    if asked_first:
        assert store._confirm(replace(peer, username="bob"), None).needs_name
    replacement, _ = make_peer()
    substituted = replace(replacement, user_id=peer.user_id, device_id=peer.device_id, username="bob")
    assert store._confirm(substituted, None).state is TrustState.KEY_CHANGED


def test_restart_substitution_and_revoke(vault, vault_root):
    store, secret, path = vault
    candidate, proof = make_peer()
    peer = candidate.user_id, candidate.device_id
    assert asyncio.run(store.lookup(*peer)) is None
    other, changed_proof = make_peer()
    changed = replace(other, user_id=peer[0], device_id=peer[1])
    with pytest.raises(TrustError):
        asyncio.run(store.approve(candidate, changed_proof))
    first = asyncio.run(store.approve(candidate, proof))
    assert first.state is TrustState.TRUSTED
    assert candidate.ed25519_public_key.encode() not in path.read_bytes()
    restarted = TrustStore(vault_root, store.scope, lambda _: secret)
    assert asyncio.run(restarted.lookup(*peer)) == first
    conflict = restarted._confirm(changed, None)
    assert conflict.state is TrustState.KEY_CHANGED and conflict.fingerprints == proof
    with pytest.raises(TrustError):
        asyncio.run(store.approve(changed, changed_proof, revision=first.revision))
    updated = asyncio.run(store.approve(changed, changed_proof, revision=conflict.revision))
    assert updated.matches(changed)
    revoked = asyncio.run(store.deny(*peer, TrustState.REVOKED))
    assert asyncio.run(restarted.lookup(*peer)) == revoked
    with pytest.raises(TrustError):
        asyncio.run(restarted.approve(changed, changed_proof, revision=revoked.revision))


def test_corrupt_missing_locked_and_cross_scope(vault, vault_root):
    store, secret, path = vault
    candidate, proof = make_peer()
    peer = candidate.user_id, candidate.device_id
    asyncio.run(store.approve(candidate, proof))
    blob = path.read_bytes()
    with pytest.raises(TrustError):
        asyncio.run(TrustStore(vault_root, store.scope, lambda _: os.urandom(32)).lookup(*peer))
    for scope in (replace(store.scope, account_id=uuid4()), replace(store.scope, server_url="https://else.test")):
        other = TrustStore(vault_root, scope, lambda _: secret)
        asyncio.run(other.initialize())
        destination = _directory(vault_root, scope, trust=True) / "trust.v1"
        destination.write_bytes(blob)
        with pytest.raises(TrustError):
            asyncio.run(other.lookup(*peer))
    for damaged in (blob[:15], blob[:-1] + bytes([blob[-1] ^ 1])):
        path.write_bytes(damaged)
        with pytest.raises(TrustError):
            asyncio.run(store.approve(candidate, proof))
        assert path.read_bytes() == damaged
    path.unlink()
    with pytest.raises(TrustError):
        asyncio.run(store.approve(candidate, proof))
    with pytest.raises(DeviceError):
        asyncio.run(store.initialize())
    assert not path.exists()


def test_concurrent_conflicting_approvals(vault):
    store, _, _ = vault
    first, proof = make_peer()
    second, other = make_peer()
    second = replace(second, user_id=first.user_id, device_id=first.device_id)

    async def race():
        results = await asyncio.gather(store.approve(first, proof), store.approve(second, other),
                                       return_exceptions=True)
        assert sum(isinstance(item, TrustError) for item in results) == 1
        current = await store.lookup(first.user_id, first.device_id)
        assert current in results and current.state is TrustState.TRUSTED

    asyncio.run(race())


def test_interrupted_approval_cannot_publish_trust(vault, monkeypatch):
    store, _, path = vault
    candidate, evidence = make_peer()
    original = path.read_bytes()

    def interrupted(*args):
        raise OSError("interrupted")

    with monkeypatch.context() as patch:
        patch.setattr(os, "replace", interrupted)
        with pytest.raises(TrustError):
            asyncio.run(store.approve(candidate, evidence))
    assert path.read_bytes() == original
    assert not list(path.parent.glob(".pending-*"))
    assert asyncio.run(store.lookup(candidate.user_id, candidate.device_id)) is None
