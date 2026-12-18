import asyncio
import os
from dataclasses import replace
from uuid import uuid4

import pytest

from client.application.directory import DeviceAvailability
from client.device._files import _directory
from client.device.trust import TrustError, TrustState
from client.device.trust_resolver import TrustResolver
from client.device.trust_store import TrustStore
from client.domain.context import AccountScope
from client.integrations.handshake_security import TrustedKeyCache
from tests.device.test_trust import make_peer


def test_scoped_lease_is_memory_only_and_expires(vault_root, monkeypatch):
    now = [0]
    scope = AccountScope("https://test.example", uuid4())
    secret = os.urandom(32)
    store = TrustStore(vault_root, scope, lambda _: secret)
    asyncio.run(store.initialize())
    candidate, evidence = make_peer()
    peer = candidate.user_id, candidate.device_id
    resolver = TrustResolver(store, ttl=10, clock=lambda: now[0])
    assert asyncio.run(resolver.confirm_key(scope, candidate)) is None
    asyncio.run(store.approve(candidate, evidence))
    assert resolver.resolve_key(scope, *peer) is None
    key = asyncio.run(resolver.confirm_key(scope, candidate))
    assert TrustedKeyCache.matches(candidate, key)
    monkeypatch.setattr(store, "_unlock", lambda _: pytest.fail("resolver read storage"))
    assert resolver.resolve_key(scope, *peer) is key
    for other in (replace(scope, server_url="https://other.test"), replace(scope, account_id=uuid4())):
        assert resolver.resolve_key(other, *peer) is None
        assert asyncio.run(resolver.confirm_key(other, candidate)) is None
    assert resolver.resolve_key(scope, str(uuid4()), peer[1]) is None
    now[0] = 10
    assert resolver.resolve_key(scope, *peer) is None
    for ttl in (0, -1, 301, True, float("nan")):
        with pytest.raises(TrustError):
            TrustResolver(store, ttl=ttl)


def test_invalidate_on_inactive_candidate_corruption_and_denial(vault_root):
    scope = AccountScope("https://test.example", uuid4())
    secret = os.urandom(32)
    store = TrustStore(vault_root, scope, lambda _: secret)
    asyncio.run(store.initialize())
    candidate, evidence = make_peer()
    peer = candidate.user_id, candidate.device_id
    asyncio.run(store.approve(candidate, evidence))
    resolver = TrustResolver(store)
    for status in (DeviceAvailability.UNKNOWN, DeviceAvailability.REVOKED):
        assert asyncio.run(resolver.confirm_key(scope, candidate))
        assert asyncio.run(resolver.confirm_key(scope, replace(candidate, availability=status))) is None
        assert resolver.resolve_key(scope, *peer) is None
    assert asyncio.run(resolver.confirm_key(scope, candidate))
    path = _directory(vault_root, scope, trust=True) / "trust.v1"
    original = path.read_bytes()
    path.write_bytes(b"damaged")
    with pytest.raises(TrustError):
        asyncio.run(resolver.confirm_key(scope, candidate))
    assert resolver.resolve_key(scope, *peer) is None
    path.write_bytes(original)
    assert asyncio.run(resolver.confirm_key(scope, candidate))
    other = TrustStore(vault_root, scope, lambda _: secret)
    asyncio.run(other.deny(*peer, TrustState.REVOKED))
    assert resolver.resolve_key(scope, *peer) is None
    assert asyncio.run(resolver.confirm_key(scope, candidate)) is None
