"""Worker-only, one-request cross-device authorization. No key transfer or automatic enrollment."""

import secrets
from dataclasses import replace
from threading import RLock
from time import time
from typing import Protocol
from uuid import UUID, uuid4

from client.device import archive
from client.device._recovery_endpoint import RecoveryEndpoint
from client.device._recovery_wire import MAX_LIFETIME, RecoveryAuthority, RecoveryTerms, digest, require
from client.device.backup_provider import _ScopedKeys, snapshot_scope
from client.integrations.recovery_repository import RecoveryRepositoryAdapter
from client.recovery.adapters.local_storage import validate_backup_ref
from client.recovery.archive import split_archive
from client.recovery.models import (
    AccountContext, AuthorizationDecision, BackupConfig, BackupEnvelope, RecoveryMode, RecoveryRequest, RecoveryRequestStatus,
    SCOPED_BACKUP_VERSION,
)
from client.recovery.recovery import RecoveryManager
from client.storage.recovery_grants import GrantLedger


class VerifiedTransfer(Protocol):
    """Phase 4-5 must attest the exact staged keys, devices, grant and live revocation policy.

    This is a trusted local verifier, never a callback or flag supplied in a remote proof.
    Must not perform network or database writes inside the import transaction.
    """

    def verify(self, terms: RecoveryTerms, authorization_ref: str, key_provider, archive_repository) -> bool: ...


def _check_snapshot(terms, raw, header):
    require(type(raw) is bytes and len(raw) <= BackupConfig().max_backup_bytes
            and digest(raw) == terms.backup_digest and header.format_version == SCOPED_BACKUP_VERSION
            and header.scope_id == snapshot_scope(terms.scope, terms.source_device)
            and str(header.owner_id) == terms.scope.account_id and str(header.backup_id) == terms.backup_id
            and header.key_id == terms.backup_key)


def _archive_ids(repository, records, *, source=None):
    ids = set()
    for record in records:
        original, encrypted = split_archive(record)
        if encrypted is not None:
            require(repository.archive is not None)
            if source is not None:
                store = repository.archive
                require(store.grant.context == source)
                message = repository.decode_message(original)
                kind, _, _ = archive.open_record(store.grant, message, encrypted)
                store.check_peer(message, kind)
            ids.add(archive._parse(encrypted)["key"])
    return tuple(sorted(ids))


class SourceApproval:
    """B2 inspects one authenticated v2 snapshot before asking B3 to prove possession."""

    def __init__(self, endpoint, request, manager):
        require(type(endpoint) is RecoveryEndpoint and endpoint.is_source and type(manager) is RecoveryManager)
        endpoint.check()
        self._lock = RLock()
        self._closed = self._cancelled = False
        self._endpoint, self._request, self._manager = endpoint, request, manager
        self._repo, self._keys = manager._repository, manager._key_provider
        ctx = endpoint.context
        require(type(request) is RecoveryRequest and request.mode is RecoveryMode.CROSS_DEVICE
                and request.status is RecoveryRequestStatus.PENDING_AUTH and request.authorization_ref is None
                and request.target_device_id == endpoint.target_device and str(request.account_id) == ctx.scope.account_id)
        require(type(manager._repository) is RecoveryRepositoryAdapter and manager._repository.scope == ctx.scope)
        require(type(manager._key_provider) is _ScopedKeys and manager._key_provider._context == ctx)
        account = AccountContext(UUID(ctx.scope.account_id), ctx.device_id)
        ref = validate_backup_ref(request.backup_ref)
        raw, envelope, messages = manager._verified_snapshot(account, ref)
        header = envelope.header
        self._original_digest = digest(raw)
        raw, header, ids = self._prepare(account, ref, messages, raw, header)
        now = int(time())
        self._terms = RecoveryTerms(ctx.scope, endpoint.server_id, str(request.request_id), str(uuid4()),
                                    ctx.device_id, endpoint.target_device, endpoint.source, endpoint.target,
                                    endpoint.authority.authority_id, ref, str(header.backup_id), digest(raw),
                                    header.key_id, ids, secrets.token_bytes(32), now, now + MAX_LIFETIME)
        _check_snapshot(self._terms, raw, header)
        self.check()

    def _prepare(self, account, ref, messages, raw, header):
        """These exact bytes are bound, so every copy must be usable."""
        return raw, header, _archive_ids(self._repo, messages, source=self._endpoint.context)

    @property
    def terms(self):
        return self._terms

    def check(self):
        require(not self._cancelled)
        self._endpoint.verify(self.terms, self._request)
        require(self._manager._repository is self._repo and self._manager._key_provider is self._keys)
        self._keys.check_current()
        if self.terms.archive_keys:
            self._manager._repository.archive.grant.check()

    def cancel(self):
        with self._lock:
            self._closed = self._cancelled = True

    def approve(self, proof, *, confirmed=False):
        with self._lock:
            require(confirmed is True and not self._closed)
            self.check()
            raw = self._manager._storage.read_bytes(self.terms.backup_ref, max_bytes=BackupConfig().max_backup_bytes)
            require(type(raw) is bytes and digest(raw) == self._original_digest)
            result = self._endpoint.approve(self.terms, self._request, proof, confirmed=confirmed)
            self.check()
            self._closed = True
            return result


class RecoveryAuthorizer:
    """B3. Bind one challenge to the current login and a durable target database."""

    def __init__(self, endpoint, manager, *, transfer: VerifiedTransfer | None = None):
        require(type(endpoint) is RecoveryEndpoint and not endpoint.is_source and type(manager) is RecoveryManager)
        repo = manager._repository
        require(type(repo) is RecoveryRepositoryAdapter and repo.scope == endpoint.context.scope
                and repo.recovery_grant is None)
        self._endpoint, self._manager, self._transfer = endpoint, manager, transfer
        self._repo, self._keys = repo, manager._key_provider
        self._lock = RLock()
        self._ledger = self._grant = self._proof = self._terms = None
        self._closed = False
        self._cancelled = set()

    def prove(self, request, challenge):
        with self._lock:
            require(self._ledger is None and not self._closed and request.request_id not in self._cancelled)
            terms = RecoveryTerms.parse(challenge)
            self._endpoint.verify(terms, request)
            signature = self._endpoint.prove(terms, request)
            ledger = GrantLedger(self._repo.database, terms.request_id, terms.grant_id, digest(terms.challenge))
            ledger.register(getattr(self._transfer, "register_pending", None))
            self._ledger, self._terms, self._proof = ledger, terms, signature
            self._endpoint.verify(terms, request)
            return signature

    def invalidate_request(self, request):
        with self._lock:
            self._cancelled.add(request.request_id)
            if self._ledger is not None and str(request.request_id) == self._ledger.request_id:
                self._closed = True
                self._ledger.close()

    def _verify(self, request, grant, status):
        require(not self._closed and self._transfer is not None and self._ledger is not None)
        terms, endpoint = self._terms, self._endpoint
        endpoint.verify(terms, request, status)
        require(terms.verify_grant(grant, endpoint.target_key, endpoint.source_key) == self._proof)
        ref = digest(grant)
        if status is not RecoveryRequestStatus.PENDING_AUTH:
            require(request.authorization_ref == ref)
        require(self._manager._repository is self._repo and self._manager._key_provider is self._keys)
        require(not terms.archive_keys or self._repo.archive is not None)
        require(getattr(self._keys, "transfer_only", None) is True)
        require(self._transfer.verify(terms, ref, self._keys, self._repo.archive) is True)
        target = AccountContext(UUID(terms.scope.account_id), terms.target_device)
        require(self._keys.backup_scope(target, restore=True) == snapshot_scope(terms.scope, terms.source_device))
        self._keys.check_current()
        endpoint.verify(terms, request, status)
        return ref

    def authorize_cross_device_recovery(self, request, *, proof=None):
        try:
            with self._lock:
                require(self._grant is None and type(proof) is dict and set(proof) == {"grant"})
                grant = proof["grant"]
                pending = RecoveryRequestStatus.PENDING_AUTH
                ref = self._verify(request, grant, pending)
                raw = self._manager._storage.read_bytes(self._terms.backup_ref,
                                                       max_bytes=BackupConfig().max_backup_bytes)
                _check_snapshot(self._terms, raw, BackupEnvelope.from_bytes(raw).header)
                self._ledger.authorize(ref, lambda: self._verify(request, grant, pending))
                self._grant = grant
                return AuthorizationDecision(True, "Verified recovery grant", ref, self._terms.source_device)
        except Exception:
            return AuthorizationDecision(False, "Recovery authorization denied")

    def restore_authorized(self, request, account, recovery_manager, *, dry_run):
        require(type(dry_run) is bool and recovery_manager is self._manager and self._grant is not None)
        require(type(account) is AccountContext and account.account_id == request.account_id
                and account.device_id == request.target_device_id)
        operation = _Import(self, request, dry_run)
        self._ledger.require_authorized(operation.check())
        return self._manager._restore(account, self._terms.backup_ref, dry_run=dry_run, grant=operation)


class _Import:
    """Verify the same immutable bytes before decryption and consume in the envelope transaction."""

    def __init__(self, owner, request, dry_run):
        self.owner, self.request, self.dry_run = owner, request, dry_run
        self.status = RecoveryRequestStatus.AUTHORIZED if dry_run else RecoveryRequestStatus.RESTORING

    def check(self):
        return self.owner._verify(self.request, self.owner._grant, self.status)

    def verify_snapshot(self, raw, header, keys):
        require(keys is self.owner._keys)
        _check_snapshot(self.owner._terms, raw, header)
        self.check()

    def bind(self, repository, messages):
        require(repository is self.owner._repo and _archive_ids(repository, messages) == self.owner._terms.archive_keys)
        self.check()
        return replace(repository, recovery_grant=self)

    def begin(self, db, write):
        require(write is not self.dry_run)
        self.owner._ledger.check(db, self.check())

    def finish(self, db, write):
        self.begin(db, write)
        if write:
            self.owner._ledger.consume(db, self.request.authorization_ref)
            consume = getattr(self.owner._transfer, "consume", None)
            if consume is not None:
                consume(db, self.request.authorization_ref)
        self.check()
