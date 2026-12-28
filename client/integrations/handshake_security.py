"""Handoff to Member 3; no trust policy, fingerprint approval or key store here.

confirm_key must independently verify identity, fingerprint and authorization;
merely reading a key/fingerprint from the same REST server is insufficient.
create_adapter loads the existing signing key behind the identity's opaque
reference. It must return a fresh adapter for the supplied scope/device, without
exporting private keys to the application. Neither operation creates new keys.
There is deliberately no default implementation that approves server candidates.
"""

import base64
import math
import threading
import time
from typing import Protocol

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from client.application.context import ApplicationContractError, ContextStamp
from client.application.directory import DeviceAvailability, DeviceCandidate
from client.application.identity import DeviceIdentity
from client.crypto.key_manager import serialize_public_key
from client.domain.context import AccountScope
from client.integrations.messaging import AdapterPort
from client.protocol.frame_dispatcher import TrustedKeyResolver


class HandshakeSecurityProvider(Protocol):
    async def confirm_key(self, scope: AccountScope, candidate: DeviceCandidate) -> Ed25519PublicKey | None: ...

    async def create_adapter(self, identity: DeviceIdentity, resolve_key: TrustedKeyResolver) -> AdapterPort: ...


class TrustedKeyCache:
    """Short, memory-only resolver. No REST, approval prompts, disk or key parsing.

    Only explicitly approved keys matching active REST candidates can enter.
    Every lookup checks the exact local scope/login/device and a bounded lease.
    The short lock protects updates shared with the bridge's crypto executor.
    """

    def __init__(self, context: ContextStamp, *, is_current, ttl=60, clock=time.monotonic):
        if (type(context) is not ContextStamp or context.device_id is None or not callable(is_current)
                or type(ttl) not in (int, float) or not math.isfinite(ttl) or not 0 < ttl <= 300):
            raise ApplicationContractError("Trusted keys require a bound context and a bounded lifetime")
        self._context, self._is_current, self._ttl, self._clock = context, is_current, ttl, clock
        self._entries = {}
        self._lock = threading.Lock()

    @property
    def refresh_interval(self):
        # The independent device resolver also has a 60-second default lease.
        return min(self._ttl, 60) / 2

    @property
    def retry_interval(self):
        return self.refresh_interval / 10

    @staticmethod
    def matches(candidate, key):
        return (isinstance(key, Ed25519PublicKey)
                and base64.b64encode(serialize_public_key(key)).decode("ascii") == candidate.ed25519_public_key)

    def install(self, candidate: DeviceCandidate, approved_key: Ed25519PublicKey):
        if (type(candidate) is not DeviceCandidate or candidate.availability != DeviceAvailability.ACTIVE
                or not self.matches(candidate, approved_key) or not self._is_current(self._context)):
            raise ApplicationContractError("Trusted key approval does not match the active candidate and login")
        with self._lock:
            self._entries[(candidate.user_id, candidate.device_id)] = (approved_key, self._clock() + self._ttl)

    def resolve_key(self, scope, peer_user_id, peer_device_id):
        if scope != self._context.scope or not self._is_current(self._context):
            return None
        with self._lock:
            entry = self._entries.get((peer_user_id, peer_device_id))
            return entry[0] if entry is not None and self._clock() < entry[1] else None

    def remove(self, peer_user_id, peer_device_id):
        with self._lock:
            self._entries.pop((peer_user_id, peer_device_id), None)

    def remaining(self, peer_user_id, peer_device_id):
        with self._lock:
            entry = self._entries.get((peer_user_id, peer_device_id))
            return max(0, entry[1] - self._clock()) if entry is not None else 0

    def clear(self):
        with self._lock:
            self._entries.clear()
