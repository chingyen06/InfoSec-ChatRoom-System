"""Worker-only signing boundary for a previously authenticated device connection."""

from client.application.context import ContextStamp
from client.crypto.key_manager import deserialize_ed25519_public_key, deserialize_x25519_public_key
from client.crypto.serialization import decode_base64
from client.crypto.signature import sign_message
from client.device._container import _open
from client.device._files import _read, _transaction
from client.device._live import _generation
from client.device._recovery_wire import RecoveryAuthority, RecoveryTerms, require
from client.device.identity import device_fingerprints
from client.device.trust import Fingerprints, TrustState, peer_id
from client.device.trust_store import TrustStore
from client.recovery.errors import AuthorizationRequiredError
from client.recovery.models import RecoveryRequestStatus


class RecoveryEndpoint:
    """The current callback must check login, connection, authority and revocation of both devices."""

    def __init__(self, provider, context, peer, authority, current):
        try:
            require(type(context) is ContextStamp and type(authority) is RecoveryAuthority
                    and authority.scope == context.scope and peer != context.device_id)
            self.context, self.authority, self.peer = context, authority, peer
            self._provider, self._current = provider, current
            self._session = provider._authenticated
            bound, self._binding, self.server_id, self.connection_id = self._session
            require(bound == context and authority.source_device in (peer, context.device_id))
            self.is_source = authority.source_device == context.device_id
            self._files = []
            self.check()
            scope = context.scope
            with _transaction(provider._root, scope) as path:
                record = self._record(path)
                self._files.append((path, _generation(path)))
                local = Fingerprints(*device_fingerprints(scope, record.material))
                local_key = record.e_key.public_key()
            root = provider._root / ("local-trust-" + context.device_id)
            store = TrustStore(root, scope, provider._unlock)
            trust_path = store._path / "trust.v1"
            record = store._access(peer_id(scope.account_id, peer),
                                   publish=lambda _: self._files.append((trust_path, _generation(trust_path))))
            require(record is not None and record.state is TrustState.TRUSTED)
            remote_key = deserialize_ed25519_public_key(decode_base64(record.ed25519_public_key))
            if self.is_source:
                self.source, self.target = local, record.fingerprints
                self.source_key, self.target_key = local_key, remote_key
                self.target_device = peer
                self.target_x = deserialize_x25519_public_key(decode_base64(record.x25519_public_key))
            else:
                self.source, self.target = record.fingerprints, local
                self.source_key, self.target_key = remote_key, local_key
                self.target_device = context.device_id
            require(self.source == authority.fingerprints)
            self.check()
        except Exception:
            raise AuthorizationRequiredError("Verified recovery devices required") from None

    def _record(self, path):
        scope = self.context.scope
        record = _open(_read(path), scope, self._provider._secret(scope))
        require(record.identity == self._binding.identity)
        return record

    def check(self):
        try:
            require(self._provider._authenticated is self._session and not self._binding.stopped.is_set())
            require(self._current(self.context, self.connection_id, self.peer, self.authority) is True)
            self._provider._secret(self.context.scope)
            require(all(_generation(path) == generation for path, generation in self._files))
        except Exception:
            raise AuthorizationRequiredError("Recovery device unavailable") from None

    def verify(self, terms, request, status=RecoveryRequestStatus.PENDING_AUTH):
        require(type(terms) is RecoveryTerms and terms.scope == self.context.scope
                and terms.server_id == self.server_id and terms.authority_id == self.authority.authority_id
                and terms.source_device == self.authority.source_device and terms.target_device == self.target_device
                and terms.source == self.source and terms.target == self.target)
        terms.check(request, status)
        self.check()

    def _sign(self, terms, request, target_signature=None):
        self.verify(terms, request)
        require(self.is_source == (target_signature is not None))
        data = terms.source_input(target_signature) if self.is_source else terms.target_input()
        with _transaction(self._provider._root, self.context.scope) as path:
            record = self._record(path)
            self.verify(terms, request)
            signature = sign_message(record.e_key, data)
            self.verify(terms, request)
            return signature

    def prove(self, terms, request):
        require(not self.is_source)
        return terms.proof(self._sign(terms, request))

    def approve(self, terms, request, proof, *, confirmed):
        require(self.is_source and confirmed is True)
        target = terms.verify_proof(proof, self.target_key)
        return terms.grant(target, self._sign(terms, request, target))
