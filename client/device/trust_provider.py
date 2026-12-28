"""Handshake security using independent local pins and the application's current login cache."""

from threading import RLock

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from client.application.identity import DeviceIdentity
from client.crypto.key_manager import serialize_public_key
from client.device.identity import DeviceError
from client.device.secure import SecureDeviceProvider
from client.device.trust import TrustError
from client.device.trust_resolver import TrustResolver
from client.integrations.handshake_security import TrustedKeyCache
from client.protocol.errors import SessionKeyError
from client.protocol.frame_dispatcher import TransportNotice, TrustedKeyResolver
from client.protocol.messaging_adapter import AuthenticatedMessage, SenderEcho


class TrustedHandshakeProvider:
    """Inject one local account's secure signing provider and trust resolver."""

    def __init__(self, keys: SecureDeviceProvider, trust: TrustResolver):
        self._keys = keys
        self._trust = trust

    async def confirm_key(self, scope, candidate):
        key = await self._trust.confirm_key(scope, candidate)
        if key is None:
            return None
        try:
            if await self._keys.load_identity(scope) is not None:
                return self._trust.resolve_key(scope, candidate.user_id, candidate.device_id)
        except DeviceError:
            pass
        self._trust.invalidate()
        return None

    async def create_adapter(self, identity: DeviceIdentity, resolve_key: TrustedKeyResolver):
        if (type(identity) is not DeviceIdentity or identity.scope != self._trust.store.scope
                or not callable(resolve_key)):
            raise TrustError("Invalid adapter binding")
        guard = _TrustedAdapter(self._trust, resolve_key)
        guard.bind(await self._keys.create_adapter(identity, guard.resolve_key))
        return guard


class _TrustedAdapter:
    """Serialize trust invalidation with adapter operations, including active traffic."""

    def __init__(self, trust, login_resolver):
        self._trust = trust
        self._login_resolver = login_resolver
        self._lock = RLock()
        self._peers = set()
        self._closed = False

    def bind(self, adapter):
        self._adapter = adapter
        self._trust._attach(self)
        adapter._binding.close = self._suspend
        if adapter._binding.stopped.is_set():
            self._suspend()
            raise TrustError("Local device unavailable")

    def _suspend(self):
        try:
            self._trust.invalidate()
        finally:
            self.close()

    def _current(self, scope, user, device):
        key = self._trust.resolve_key(scope, user, device)
        if key is None:
            return None
        try:
            approved = self._login_resolver(scope, user, device)
            if isinstance(approved, Ed25519PublicKey) and serialize_public_key(approved) == serialize_public_key(key):
                return key
        except Exception:
            return None
        return None

    def resolve_key(self, scope, user, device):
        key = self._current(scope, user, device)
        if key is not None:
            self._peers.add((user, device))
        return key

    def drop_trust(self, peer):
        with self._lock:
            if self._closed:
                return
            cache = getattr(self._login_resolver, "__self__", None)
            if isinstance(cache, TrustedKeyCache):
                if peer is None:
                    cache.clear()
                else:
                    cache.remove(*peer)
            if self._adapter._binding.stopped.is_set():
                self._peers.clear()
                return
            for user, device in tuple(self._peers):
                if peer is None or (user, device) == peer:
                    self.invalidate_peer(device)

    def _expire(self):
        stale = set()
        for user, device in tuple(self._peers):
            if self._current(self._trust.store.scope, user, device) is None:
                self.invalidate_peer(device)
                stale.add((user, device))
        return stale

    @staticmethod
    def _affected(result, kwargs, stale):
        if "peer_user_id" in kwargs:
            return (kwargs["peer_user_id"], kwargs["peer_device_id"]) in stale
        if isinstance(result, AuthenticatedMessage):
            return (result.header.sender_id, result.header.sender_device_id) in stale
        if isinstance(result, SenderEcho):
            header = result.message.envelope.header
            return (header.recipient_id, header.recipient_device_id) in stale
        if isinstance(result, TransportNotice):
            return False
        # HandshakeAction and SessionInfo carry the verified session identity.
        info = getattr(result, "session", result)
        return (info.peer_user_id, info.peer_device_id) in stale

    def _run(self, operation, *args, **kwargs):
        try:
            return self._checked(operation, *args, **kwargs)
        except SessionKeyError:
            if self._adapter._binding.stopped.is_set():
                self._suspend()
            elif not self._trust._storage_current():
                self._trust.invalidate()
            raise

    def _checked(self, operation, *args, **kwargs):
        with self._lock:
            if not self._trust._storage_current():
                raise SessionKeyError("Trust store changed")
            self._expire()
            result = operation(*args, **kwargs)
            # Trust may expire or be withdrawn during signature or AEAD verification.
            stale = self._expire()
            if not self._trust._storage_current() or (stale and self._affected(result, kwargs, stale)):
                raise SessionKeyError("Peer trust changed during operation")
            self._adapter._check_binding()
            return result

    def start_handshake(self, *, peer_user_id, peer_device_id):
        return self._run(self._adapter.start_handshake, peer_user_id=peer_user_id, peer_device_id=peer_device_id)

    def receive_frame(self, raw_frame):
        return self._run(self._adapter.receive_frame, raw_frame)

    def encrypt_for_peer(self, *, peer_user_id, peer_device_id, plaintext, session_id=None):
        return self._run(self._adapter.encrypt_for_peer, peer_user_id=peer_user_id,
                         peer_device_id=peer_device_id, plaintext=plaintext, session_id=session_id)

    def get_session_info(self, session_id):
        return self._run(self._adapter.get_session_info, session_id)

    def abort_handshake(self, session_id):
        return self._adapter.abort_handshake(session_id)

    def close_session(self, session_id):
        return self._adapter.close_session(session_id)

    def invalidate_peer(self, peer_device_id):
        with self._lock:
            self._peers = {peer for peer in self._peers if peer[1] != peer_device_id}
            return self._adapter.invalidate_peer(peer_device_id)

    def close_peer(self, peer_device_id):
        return self.invalidate_peer(peer_device_id)

    def cleanup_inactive(self):
        with self._lock:
            self._expire()
            return self._adapter.cleanup_inactive()

    def close(self):
        with self._lock:
            self._closed = True
            self._peers.clear()
            return self._adapter.close()
