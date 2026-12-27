"""Real paired device vaults and P4 backups. The transfer boundary is test-only until Phase 4-5."""

import asyncio
import json
import os
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from uuid import uuid4

import pytest

from client.application.context import ContextStamp
from client.application.directory import DeviceAvailability, DeviceCandidate
from client.crypto.key_manager import deserialize_ed25519_public_key
from client.crypto.serialization import decode_base64
from client.device import _recovery_wire, archive
from client.device.archive_keys import ArchiveError, open_archive
from client.device._possession import PendingDeviceProof
from client.device.authentication import authenticate_device
from client.device.backup_provider import DeviceBackupSecurityProvider
from client.device.identity import device_fingerprints
from client.device.recovery_authorization import RecoveryAuthority, RecoveryAuthorizer, RecoveryTerms, SourceApproval
from client.device.trust import Fingerprints, TrustState
from client.device.trust_store import TrustStore
from client.domain.context import AccountScope
from client.integrations.device_keys import DeviceKeyAccess
from client.integrations.recovery_repository import RecoveryRepositoryAdapter
from client.protocol.canonical import canonical_json_bytes
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.backup import BackupManager
from client.recovery.errors import AuthorizationRequiredError, InvalidStateTransitionError, RepositoryTransactionError
from client.recovery.models import AccountContext, RecoveryRequestStatus
from client.recovery.recovery import RecoveryManager, RecoveryRequestManager
from client.storage.archives import ArchiveRepository, maintain_archives
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository
from tests.device.recovery_contract import packets
from tests.device.test_authentication import Socket


run = asyncio.run
Denied = AuthorizationRequiredError
Status = RecoveryRequestStatus


def device(root, scope, device_id):
    root.mkdir(mode=0o700)
    ctx = ContextStamp(scope, uuid4(), device_id)
    access = DeviceKeyAccess(root)
    access.unlock(ctx, os.urandom(32))
    material = run(access.provision(scope, "device"))
    identity = run(access.bind_device(material, device_id))
    provider = access.provider_for(ctx)
    pins = Fingerprints(*device_fingerprints(scope, material))
    candidate = DeviceCandidate(ctx.device_id, scope.account_id, "device", material.x25519_public_key,
                                material.ed25519_public_key, DeviceAvailability.ACTIVE)
    trust_root = root / ("local-trust-" + ctx.device_id)
    trust_root.mkdir(mode=0o700)
    store = TrustStore(trust_root, scope, access.unlock_source_for(ctx))
    run(store.initialize())
    connection = str(uuid4())
    public = deserialize_ed25519_public_key(decode_base64(material.ed25519_public_key))
    verifier = PendingDeviceProof(scope, ctx.device_id, connection, lambda *_: public, server_id="server")
    sock = Socket(json.dumps({"v": 1, "type": "auth_challenge", "data": json.loads(verifier.challenge_bytes)}),
                  json.dumps({"v": 1, "type": "auth_ok", "data": {"device_id": ctx.device_id,
                                                                   "connection_id": connection}}))
    assert run(authenticate_device(sock, ctx, identity, provider, server_id="server")) == connection
    assert verifier.consume(decode_base64(sock.sent[0]["data"]["signature"]), connection_id=connection)
    return SimpleNamespace(ctx=ctx, provider=provider, pins=pins, candidate=candidate, trust=store,
                           account=AccountContext(scope.account_id, ctx.device_id), access=access,
                           connection=connection, identity=identity)


def repository(path, scope):
    database = LocalDatabase(path)
    MessageRepository(database, scope).save_account("owner")
    return RecoveryRepositoryAdapter(database, scope)


@pytest.fixture(scope="module")
def pair(packets):
    with TemporaryDirectory() as folder:
        root = Path(folder)
        scope = AccountScope("https://chat.test", packets[0]["recipient_id"])
        a = device(root / "a", scope, packets[0]["recipient_device_id"])
        b = device(root / "b", scope, str(uuid4()))
        authority = RecoveryAuthority(scope, str(uuid4()), a.ctx.device_id, a.pins)
        for local, remote in ((a, b), (b, a)):
            def current(ctx, connection, peer, policy, local=local, remote=remote):
                return (ctx == local.ctx and connection == local.connection and peer == remote.ctx.device_id
                        and policy == authority and local.access.is_unlocked(ctx))
            local.current = current
            with pytest.raises(Denied):
                local.provider.recovery_endpoint(local.ctx, remote.ctx.device_id, authority, current=current)
            run(local.trust.approve(remote.candidate, remote.pins))
            local.endpoint = local.provider.recovery_endpoint(local.ctx, remote.ctx.device_id, authority, current=current)
        security = DeviceBackupSecurityProvider(a.access, authorized=lambda c: c == a.ctx)
        run(security.provision(a.ctx))
        repo = repository(root / "a.db", scope)
        repo.import_messages_atomic(a.account.account_id, [repo.encode_message(p) for p in packets])
        storage = LocalFileBackupStorage(root / "backup")
        BackupManager(repo, storage, key_provider=run(security.backup_keys(a.ctx))).create_backup(a.account, "one.enc")
        a.manager = RecoveryManager(repo, storage, key_provider=run(security.restore_keys(a.ctx)))
        yield a, b, authority, storage


class TestOnlyStaging:
    """Exercise the 4-4 transaction contract without implementing or installing transferred keys."""

    __test__ = False
    transfer_only = True

    def __init__(self, a, b):
        self.a, self.b = a, b
        self.provider = a.manager._key_provider
        self.expected = None

    def verify(self, terms, ref, keys, archive):
        self.source.check()
        return keys is self and self.expected == (terms, ref) and archive is None

    def check_current(self):
        self.provider.check_current()

    def backup_scope(self, account, *, restore):
        assert restore and account == self.b.account
        return self.provider.backup_scope(self.a.account, restore=True)

    def get_backup_key(self, owner, ref):
        assert self.expected[0].backup_key == ref
        return self.provider.get_backup_key(owner, ref)


@pytest.fixture
def flow(pair, vault_root):
    a, b, authority, storage = pair
    repo = repository(vault_root / "target.db", b.ctx.scope)
    staged = TestOnlyStaging(a, b)
    restore = RecoveryManager(repo, storage, key_provider=staged)
    verifier = RecoveryAuthorizer(b.endpoint, restore, transfer=staged)
    manager = RecoveryRequestManager(verifier)
    request = manager.create_cross_device_request(b.account, target_device_id=b.ctx.device_id, backup_ref="one.enc")
    source = SourceApproval(a.endpoint, request, a.manager)
    staged.source = source
    proof = verifier.prove(request, source.terms.encode())
    return SimpleNamespace(a=a, b=b, authority=authority, storage=storage, repo=repo, staged=staged,
                           restore=restore, verifier=verifier, manager=manager, request=request, source=source,
                           proof=proof, terms=source.terms)


def permit(flow):
    grant = flow.source.approve(flow.proof, confirmed=True)
    ref = sha256(grant).hexdigest()
    flow.staged.expected = flow.terms, ref
    flow.grant = grant
    return {"grant": grant}


def authorize(flow):
    result = flow.manager.authorize_request(flow.request.request_id, proof=permit(flow))
    assert result.authorization_ref == flow.staged.expected[1]
    assert result.status == Status.AUTHORIZED
    return result


def restore(flow, **kwargs):
    return flow.manager.execute_cross_device_restore(flow.request.request_id, account=flow.b.account,
                                                      recovery_manager=flow.restore, **kwargs)


def state(flow):
    with closing(flow.repo.database.connect()) as db:
        return db.execute("SELECT state FROM recovery_grants").fetchone()[0]


def test_explicit_approval_preview_and_atomic_consumption(flow):
    f = flow
    assert RecoveryTerms.parse(f.terms.encode()) == f.terms
    with pytest.raises(Denied):
        f.source.approve(f.proof)
    with pytest.raises(Denied):
        f.source.approve(f.proof + b" ", confirmed=True)
    authorize(f)
    with pytest.raises(Denied):
        f.source.approve(f.proof, confirmed=True)
    with pytest.raises(InvalidStateTransitionError):
        f.manager.authorize_request(f.request.request_id, proof={"grant": f.grant})
    for override in ("other.enc", "one.enc"):
        with pytest.raises(Denied):
            restore(f, backup_ref=override)
    with pytest.raises(Denied):
        f.restore.restore_backup(f.b.account, "one.enc")
    assert restore(f, dry_run=True).result.inserted == 2
    assert state(f) == "authorized" and not f.repo.snapshot_messages(f.request.account_id)
    assert restore(f).status == Status.COMPLETED
    assert state(f) == "consumed" and len(f.repo.snapshot_messages(f.request.account_id)) == 2
    with pytest.raises(InvalidStateTransitionError):
        restore(f)
    restarted = RecoveryAuthorizer(f.b.endpoint, f.restore, transfer=f.staged)
    with pytest.raises(Denied):
        restarted.prove(f.request, f.terms.encode())
    assert not restarted.authorize_cross_device_recovery(f.request, proof={"grant": f.grant}).authorized


def test_strict_proofs_and_every_signed_field(flow):
    f = flow
    valid = permit(f)
    for invalid in (None, {}, {"grant": True}, {**valid, "override": True}, {"grant": f.grant + b" "},
                    {"grant": b'{"terms":{},' + f.grant[1:]}, {"grant": f.proof}, {"grant": b"x" * 16385}):
        assert not f.verifier.authorize_cross_device_recovery(f.request, proof=invalid).authorized
    for field in (*f.terms.payload(), "source_signature", "target_signature"):
        data = json.loads(f.grant)
        target = data if field.endswith("signature") else data["terms"]
        target[field] = "changed"
        bad = canonical_json_bytes(data)
        assert not f.verifier.authorize_cross_device_recovery(f.request, proof={"grant": bad}).authorized
    for name, value in (("request_id", uuid4()), ("target_device_id", str(uuid4())),
                        ("backup_ref", "other.enc"), ("account_id", uuid4())):
        assert not f.verifier.authorize_cross_device_recovery(replace(f.request, **{name: value}), proof=valid).authorized
    f.staged.expected = None
    assert not f.verifier.authorize_cross_device_recovery(f.request, proof=valid).authorized
    f.staged.expected = f.terms, sha256(f.grant).hexdigest()
    decision = f.verifier.authorize_cross_device_recovery(f.request, proof=valid)
    assert decision.authorized and decision.authorized_by_device_id == f.a.ctx.device_id
    assert not f.verifier.authorize_cross_device_recovery(f.request, proof=valid).authorized


def test_no_transfer_no_authorization(flow):
    f = flow
    blocked = RecoveryAuthorizer(f.b.endpoint, f.restore)
    mgr = RecoveryRequestManager(blocked)
    request = mgr.create_cross_device_request(f.b.account, target_device_id=f.b.ctx.device_id, backup_ref="one.enc")
    src = SourceApproval(f.a.endpoint, request, f.a.manager)
    signature = blocked.prove(request, src.terms.encode())
    with pytest.raises(Denied):
        mgr.authorize_request(request.request_id, proof={"grant": src.approve(signature, confirmed=True)})
    assert mgr.get_request(request.request_id).status == Status.PENDING_AUTH


def test_no_login_only_bootstrap_or_unpinned_authority(pair):
    a, b, authority, _ = pair
    for provider, policy in ((b.access.provider_for(b.ctx), authority),
                             (b.provider, replace(authority, fingerprints=b.pins))):
        with pytest.raises(Denied):
            provider.recovery_endpoint(b.ctx, a.ctx.device_id, policy, current=lambda *_: True)
    with pytest.raises(Denied):
        b.provider.recovery_endpoint(b.ctx, a.ctx.device_id, authority, current=lambda *_: False)


def test_substitutions_and_cross_scope(flow):
    f = flow
    terms = f.terms
    for changed in (replace(terms, scope=replace(terms.scope, server_url="https://other.test")),
                    replace(terms, authority_id=str(uuid4())), replace(terms, server_id="another"),
                    replace(terms, target_device=str(uuid4())), replace(terms, source_device=str(uuid4())),
                    replace(terms, target=replace(terms.target, x25519="a" * 64)),
                    replace(terms, source=replace(terms.source, ed25519="b" * 64))):
        with pytest.raises(Denied):
            f.b.endpoint.verify(changed, f.request)
    grant = permit(f)["grant"]
    for changed in (replace(terms, backup_id=str(uuid4())), replace(terms, backup_key=uuid4().hex),
                    replace(terms, archive_keys=(uuid4().hex,)), replace(terms, grant_id=str(uuid4())),
                    replace(terms, challenge=os.urandom(32)), replace(terms, expires=terms.expires - 1)):
        with pytest.raises(Denied):
            changed.verify_grant(grant, f.b.endpoint.target_key, f.b.endpoint.source_key)
    for bad in (terms.encode() + b" ", b"{}", b'{"version":1,' + terms.encode()[1:],
                canonical_json_bytes(dict(terms.payload(), version=True)),
                canonical_json_bytes(dict(terms.payload(), purpose="chat")),
                canonical_json_bytes(dict(terms.payload(), expires=terms.issued + 301))):
        with pytest.raises(Denied):
            RecoveryTerms.parse(bad)


def test_cancel_and_restart_cannot_reauthorize(flow):
    f = flow
    approved = authorize(f)
    f.manager.cancel_request(f.request.request_id)
    assert state(f) == "closed"
    with pytest.raises(Denied):
        f.verifier.restore_authorized(approved, f.b.account, f.restore, dry_run=True)
    fresh = RecoveryAuthorizer(f.b.endpoint, f.restore, transfer=f.staged)
    with pytest.raises(Denied):
        fresh.prove(f.request, f.terms.encode())


@pytest.mark.parametrize("change", ["source_cancel", "target_logout", "expiry", "staging", "file"])
def test_change_after_preview_is_terminal_and_atomic(flow, change, monkeypatch):
    f = flow
    authorize(f)
    assert restore(f, dry_run=True).result.dry_run
    if change == "source_cancel":
        f.source.cancel()
    elif change == "target_logout":
        monkeypatch.setattr(f.b, "connection", str(uuid4()))
    elif change == "expiry":
        monkeypatch.setattr(_recovery_wire, "time", lambda: f.terms.expires)
    elif change == "staging":
        f.staged.expected = None
    else:
        original = f.storage.read_bytes("one.enc")
        swapped = json.loads(original)
        text = swapped["ciphertext"]
        swapped["ciphertext"] = ("B" if text.startswith("A") else "A") + text[1:]
        monkeypatch.setattr(f.storage, "read_bytes", lambda *a, **k: canonical_json_bytes(swapped))
    with pytest.raises(Denied):
        restore(f)
    assert state(f) == "closed"
    assert f.manager.get_request(f.request.request_id).status == Status.FAILED
    assert not f.repo.snapshot_messages(f.request.account_id)


def test_database_error_rolls_back_grant_and_all_messages(flow):
    f = flow
    authorize(f)
    with closing(f.repo.database.connect()) as db, db:
        db.execute("""CREATE TRIGGER fail_consume AFTER UPDATE ON recovery_grants WHEN NEW.state='consumed'
                      BEGIN SELECT RAISE(ABORT, 'injected failure'); END""")
    with pytest.raises(RepositoryTransactionError):
        restore(f)
    assert not f.repo.snapshot_messages(f.request.account_id)
    assert state(f) == "closed"
    with pytest.raises(InvalidStateTransitionError):
        restore(f)


def test_racing_authorizations_and_consumers(flow):
    f = flow
    proof = permit(f)

    def attempt(operation):
        try:
            return operation()
        except (Denied, InvalidStateTransitionError):
            return None

    with ThreadPoolExecutor(2) as pool:
        approved = list(pool.map(attempt, [lambda: f.manager.authorize_request(f.request.request_id, proof=proof)] * 2))
        assert sum(bool(result) for result in approved) == 1
        authorized = next(result for result in approved if result)
        restoring = replace(authorized, status=Status.RESTORING)
        results = list(pool.map(attempt, [lambda: f.verifier.restore_authorized(
            restoring, f.b.account, f.restore, dry_run=False)] * 2))
        assert sum(bool(result) for result in results) == 1
    assert state(f) == "consumed" and len(f.repo.snapshot_messages(f.request.account_id)) == 2


def test_trust_revocation_invalidates_pinned_verifier(packets, vault_root):
    scope = AccountScope("https://chat.test", packets[0]["recipient_id"])
    source = device(vault_root / "source", scope, str(uuid4()))
    target = device(vault_root / "target", scope, str(uuid4()))
    authority = RecoveryAuthority(scope, str(uuid4()), source.ctx.device_id, source.pins)
    run(target.trust.approve(source.candidate, source.pins))
    endpoint = target.provider.recovery_endpoint(target.ctx, source.ctx.device_id, authority, current=lambda *_: True)
    endpoint.check()
    run(target.trust.deny(scope.account_id, source.ctx.device_id, TrustState.REVOKED))
    with pytest.raises(Denied):
        endpoint.check()
    with pytest.raises(Denied):
        target.provider.recovery_endpoint(target.ctx, source.ctx.device_id, authority, current=lambda *_: True)


def test_authenticated_archive_ids_and_missing_archive_staging(flow, packets, vault_root):
    f = flow
    grant = open_archive(f.a.access, f.a.ctx, os.urandom(32), "create", lambda: True)
    repo = repository(vault_root / "with-archive.db", f.a.ctx.scope)
    maintain_archives(repo.database, f.a.ctx, initialize=True)
    repo = replace(repo, archive=ArchiveRepository(repo.database, grant, lambda *_: True))
    message = MessageRepository(repo.database, f.a.ctx.scope).save_message(packets[0])
    repo.archive.save(message, archive._received(grant, message, b"private-text"))
    security = DeviceBackupSecurityProvider(f.a.access, authorized=lambda ctx: ctx == f.a.ctx)
    storage = LocalFileBackupStorage(vault_root / "bound")
    BackupManager(repo, storage, key_provider=run(security.backup_keys(f.a.ctx))).create_backup(f.a.account, "copy.enc")
    manager = RecoveryManager(repo, storage, key_provider=run(security.restore_keys(f.a.ctx)))
    request = replace(f.request, request_id=uuid4(), backup_ref="copy.enc")
    source = SourceApproval(f.a.endpoint, request, manager)
    assert source.terms.archive_keys == (grant.active,)
    target = RecoveryAuthorizer(f.b.endpoint, RecoveryManager(f.repo, storage, key_provider=f.staged), transfer=f.staged)
    proof = target.prove(request, source.terms.encode())
    signed = source.approve(proof, confirmed=True)
    f.staged.expected = source.terms, sha256(signed).hexdigest()
    assert not target.authorize_cross_device_recovery(request, proof={"grant": signed}).authorized
    assert b"private-text" not in signed and grant._keys[grant.active][0] not in signed
    grant.close()
    with pytest.raises(ArchiveError) as failure:
        source.check()
    assert "private-text" not in str(failure.value)


def test_revoked_during_import_rolls_back(flow, monkeypatch):
    f = flow
    authorize(f)
    original = MessageRepository.save_message_in_transaction

    def revoke_after_first_write(repo, db, message):
        result = original(repo, db, message)
        f.source.cancel()
        return result

    monkeypatch.setattr(MessageRepository, "save_message_in_transaction", revoke_after_first_write)
    with pytest.raises(Denied):
        restore(f)
    assert state(f) == "closed"
    assert not f.repo.snapshot_messages(f.request.account_id)


def test_unverified_flag_cannot_replace_authorizer(flow):
    class BooleanOnly:
        def authorize_cross_device_recovery(self, request, *, proof=None):
            from client.recovery.models import AuthorizationDecision
            return AuthorizationDecision(True, "unverified", "untrusted", flow.a.ctx.device_id)

    mgr = RecoveryRequestManager(BooleanOnly())
    req = mgr.create_cross_device_request(flow.b.account, target_device_id=flow.b.ctx.device_id, backup_ref="one.enc")
    with pytest.raises(Denied):
        mgr.authorize_request(req.request_id)
    assert mgr.get_request(req.request_id).status == Status.PENDING_AUTH
