"""Single-use worker operations for independently authenticated devices."""

from dataclasses import replace
from secrets import token_bytes
from threading import RLock
from time import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from client.device._recovery_wire import RecoveryTerms, digest, require
from client.device._transfer import Delivery, History, TransferSource, reseal, unpack
from client.device.backup_provider import snapshot_scope
from client.device.recovery_authorization import RecoveryAuthorizer, _check_snapshot
from client.recovery.errors import AuthorizationRequiredError
from client.recovery.models import AccountContext, BackupConfig, BackupEnvelope
from client.recovery.recovery import RecoveryManager, RecoveryRequestManager
from client.storage.recovery_transfers import TransferLedger


class _Installed:
    """A fresh one-use AES key protects a single in-memory slot. Nothing is resumable."""

    transfer_only = True

    def __init__(self, endpoint, current, repository):
        self.endpoint, self.current = endpoint, current
        self.ledger = TransferLedger(repository.database, endpoint.context)
        self.register_pending = self.ledger.register
        self.local = repository.archive
        self.slot = self.snapshot = self.ref = self.terms = None
        self.account = AccountContext(endpoint.context.scope.account_id, endpoint.context.device_id)

    def check(self):
        self.endpoint.check()
        t = self.terms
        require(t.issued <= time() < t.expires and self.current(t, self.ref) is True)
        if t.archive_keys:
            require(self.local is not None and self.local.grant.context == self.endpoint.context
                    and self.local.grant.capture is True
                    and set(self.local.grant._keys).isdisjoint((t.backup_key, *t.archive_keys)))
            self.local.grant.check()

    def check_current(self):
        require(self.slot is not None)
        self.check()

    def install(self, delivery, proof, request):
        t, endpoint = self.terms, self.endpoint
        require(type(delivery) is Delivery and self.slot is None)
        endpoint.verify(t, request)
        require(t.verify_grant(delivery.grant, endpoint.target_key, endpoint.source_key) == proof)
        self.ref = digest(delivery.grant)
        self.check()
        raw = delivery.snapshot
        require(type(raw) is bytes and len(raw) <= BackupConfig().max_backup_bytes and digest(raw) == t.backup_digest)
        _check_snapshot(t, raw, BackupEnvelope.from_bytes(raw).header)
        material = unpack(endpoint, t, delivery, self.check, lambda: self.ledger.verify(t, self.ref))
        cipher = AESGCM(AESGCM.generate_key(bit_length=256))
        nonce = token_bytes(12)
        sealed = cipher.encrypt(nonce, material, self.ref.encode("ascii"))
        self.ledger.install(t, self.ref, self.check)
        self.slot, self.snapshot = (cipher, nonce, sealed), raw

    def _open(self):
        self.check_current()
        cipher, nonce, sealed = self.slot
        return cipher.decrypt(nonce, sealed, self.ref.encode("ascii"))

    def discard(self):
        self.slot = self.snapshot = None

    def verify(self, terms, authorization_ref, key_provider, archive_repository):
        self.check_current()
        return (terms == self.terms and authorization_ref == self.ref and key_provider is self
                and archive_repository is (self if self.local else None))

    def consume(self, db, ref):
        require(ref == self.ref)
        self.ledger.consume(db, ref)

    def read_bytes(self, ref, *, max_bytes):
        self.check_current()
        require(ref == self.terms.backup_ref and len(self.snapshot) <= max_bytes)
        return self.snapshot

    def backup_scope(self, account, *, restore):
        self.check_current()
        require(restore is True and account == self.account)
        return snapshot_scope(self.terms.scope, self.terms.source_device)

    def get_backup_key(self, owner, identifier):
        require(owner == self.account.account_id and identifier == self.terms.backup_key)
        return self._open()[:32]

    @property
    def scope(self):
        return self.local.scope

    @property
    def database(self):
        return self.local.database

    @property
    def grant(self):
        return self.local.grant

    def import_record(self, db, message, blob, *, dry_run):
        t = self.terms
        source = History(replace(self.endpoint.context, device_id=t.source_device), t.archive_keys[0],
                         self._open()[32:], self.check_current, capture=False)
        sealed = reseal(source, self.grant, message, blob)
        self.local.import_record(db, message, sealed, dry_run=dry_run)


class TransferTarget:
    """Create one worker per request. current checks live revocation for the exact signed grant."""

    def __init__(self, endpoint, repository, ref, *, current):
        endpoint.check()
        require(callable(current) and not endpoint.is_source)
        self._lock = RLock()
        keys = self._keys = _Installed(endpoint, current, repository)
        if repository.archive is not None:
            repository = replace(repository, archive=keys)
        self._manager = RecoveryManager(repository, keys, key_provider=keys)
        self._auth = RecoveryAuthorizer(endpoint, self._manager, transfer=keys)
        self._requests = RecoveryRequestManager(self._auth)
        keys.ledger.reconcile()
        self.request = self._requests.create_cross_device_request(
            keys.account, target_device_id=keys.account.device_id, backup_ref=ref)
        self._proof = None
        self._closed = False

    def prove(self, challenge, *, confirmed=False):
        with self._lock:
            require(not self._closed and self._proof is None and confirmed is True)
            terms = RecoveryTerms.parse(challenge)
            require(len(terms.archive_keys) <= 1)
            self._proof = self._auth.prove(self.request, challenge)
            self._keys.terms = terms
            return self._proof

    def accept(self, delivery):
        with self._lock:
            require(not self._closed and self._proof is not None and self._keys.slot is None)
            try:
                self._keys.install(delivery, self._proof, self.request)
                return self._requests.authorize_request(self.request.request_id, proof={"grant": delivery.grant})
            except Exception:
                self.cancel()
                raise AuthorizationRequiredError("Transfer rejected") from None

    def cancel(self):
        with self._lock:
            if not self._closed:
                self._closed = True
                self._keys.discard()
                try:
                    self._requests.cancel_request(self.request.request_id)
                finally:
                    self._keys.ledger.fail(str(self.request.request_id))

    @property
    def omitted(self):
        """Copies left out by the last preview or restore. Their envelopes are kept."""
        return len(self._manager._repository.omitted)

    def restore(self, *, dry_run=False):
        with self._lock:
            require(type(dry_run) is bool and not self._closed and self._keys.slot is not None)
            try:
                result = self._requests.execute_cross_device_restore(
                    self.request.request_id, account=self._keys.account, recovery_manager=self._manager, dry_run=dry_run)
            except Exception:
                self._keys.discard()
                self._closed = True
                self._keys.ledger.fail(str(self.request.request_id))
                if dry_run is True:
                    self._requests.fail_request(self.request.request_id, reason="Preview failed")
                raise
            if not dry_run:
                self._closed = True
                self._keys.discard()
            return result
