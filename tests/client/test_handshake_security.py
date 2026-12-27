import base64
import unittest
from dataclasses import replace

from client.application.context import ApplicationContractError, LoginContext
from client.application.directory import DeviceAvailability, DeviceCandidate
from client.crypto.key_manager import generate_ed25519_keypair, serialize_public_key
from client.domain.context import AccountScope
from client.integrations.handshake_security import TrustedKeyCache
from tests.client.test_messages import ALICE, BOB
from tests.client.test_schema_v2 import DEVICE, PEER_DEVICE, SERVER


class TrustedKeyCacheTests(unittest.TestCase):
    def setUp(self):
        self.context = LoginContext(AccountScope(SERVER, ALICE), "fixture-token", device_id=DEVICE).stamp
        _, self.public = generate_ed25519_keypair()
        self.candidate = DeviceCandidate(PEER_DEVICE, BOB, "fixture", "unused",
                                         base64.b64encode(serialize_public_key(self.public)).decode(), DeviceAvailability.ACTIVE)
        self.current, self.now = True, 0
        self.cache = TrustedKeyCache(self.context, is_current=lambda origin: self.current and origin == self.context,
                                     ttl=10, clock=lambda: self.now)

    def test_lookup_is_memory_only_scoped_and_expires_at_deadline(self):
        self.cache.install(self.candidate, self.public)
        self.assertIs(self.cache.resolve_key(self.context.scope, BOB, PEER_DEVICE), self.public)
        self.assertIsNone(self.cache.resolve_key(AccountScope(SERVER, BOB), BOB, PEER_DEVICE))
        self.assertIsNone(self.cache.resolve_key(AccountScope("https://other.example.test", ALICE), BOB, PEER_DEVICE))
        self.assertIsNone(self.cache.resolve_key(self.context.scope, ALICE, PEER_DEVICE))
        self.now = 10
        self.assertIsNone(self.cache.resolve_key(self.context.scope, BOB, PEER_DEVICE))

    def test_stale_login_cannot_use_or_install_an_approved_key(self):
        self.cache.install(self.candidate, self.public)
        self.current = False
        self.assertIsNone(self.cache.resolve_key(self.context.scope, BOB, PEER_DEVICE))
        with self.assertRaises(ApplicationContractError):
            self.cache.install(self.candidate, self.public)

    def test_unknown_revoked_malformed_or_mismatched_candidates_cannot_enter_cache(self):
        _, different = generate_ed25519_keypair()
        for candidate, key in ((replace(self.candidate, availability=DeviceAvailability.UNKNOWN), self.public),
                               (replace(self.candidate, availability=DeviceAvailability.REVOKED), self.public),
                               (replace(self.candidate, ed25519_public_key="malformed"), self.public),
                               (self.candidate, different), (self.candidate, object())):
            with self.subTest(candidate=candidate, key=type(key).__name__):
                with self.assertRaises(ApplicationContractError):
                    self.cache.install(candidate, key)
        self.assertIsNone(self.cache.resolve_key(self.context.scope, BOB, PEER_DEVICE))

    def test_removal_and_clear_discard_approvals(self):
        self.cache.install(self.candidate, self.public)
        self.cache.remove(BOB, PEER_DEVICE)
        self.assertIsNone(self.cache.resolve_key(self.context.scope, BOB, PEER_DEVICE))
        self.cache.install(self.candidate, self.public)
        self.cache.clear()
        self.assertIsNone(self.cache.resolve_key(self.context.scope, BOB, PEER_DEVICE))

    def test_unbound_context_and_unbounded_cache_lifetimes_are_rejected(self):
        for ttl in (0, -1, float("inf"), float("nan"), 301, True):
            with self.assertRaises(ApplicationContractError):
                TrustedKeyCache(self.context, is_current=lambda origin: True, ttl=ttl)
        with self.assertRaises(ApplicationContractError):
            TrustedKeyCache(replace(self.context, device_id=None), is_current=lambda origin: True)
