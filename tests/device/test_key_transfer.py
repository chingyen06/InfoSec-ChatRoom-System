"""Phase 4-5 uses real device keys, backup encryption and SQLite transactions."""

from contextlib import closing
from dataclasses import replace
import json
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from client.application.recovery_transfer import TransferDecision
from client.device._transfer import _suite
from client.device.key_transfer import TransferSource, TransferTarget
from client.protocol.canonical import canonical_json_bytes
from client.storage.messages import MessageRepository
from tests.device.recovery_contract import packets
from tests.device.test_recovery_authorization import Denied, Status, pair, repository


def test_hpke():
    suite = _suite()
    recipient = X25519PrivateKey.generate()
    public = recipient.public_key()
    data = bytes([1]) * 32
    a, b = (suite.encrypt(data, public, info=b"abc") for _ in range(2))
    assert a[:32] != b[:32]
    assert all(suite.decrypt(x, recipient, info=b"abc") == data for x in (a, b))
    for key, info in ((recipient, b"abd"), (X25519PrivateKey.generate(), b"abc")):
        with pytest.raises(InvalidTag):
            suite.decrypt(a, key, info=info)
    with pytest.raises(InvalidTag):
        suite.decrypt(a[:-1] + bytes([a[-1] ^ 1]), recipient, info=b"abc")
    for point in (bytes(32), bytes([1]) + bytes(31)):
        with pytest.raises(InvalidTag):
            suite.decrypt(point + a[32:], recipient, info=b"abc")
        with pytest.raises(ValueError):
            suite.encrypt(data, X25519PublicKey.from_public_bytes(point), info=b"abc")


def start(a, b, repo, manager, ref):
    f = SimpleNamespace(a=a, b=b, repo=repo, live=True)
    f.target = TransferTarget(b.endpoint, repo, ref, current=lambda t, d: f.live and f.source.current(t, d))
    f.source = TransferSource(a.endpoint, f.target.request, manager)
    receiver = TransferDecision(f.target, f.source.terms.encode())
    proof = receiver.decide(receiver.review, confirmed=True)
    sender = TransferDecision(f.source, proof)
    assert sender.review == receiver.review
    f.delivery = sender.decide(sender.review, confirmed=True)
    return f


@pytest.fixture
def flow(pair, tmp_path):
    a, b, _, _ = pair
    return start(a, b, repository(tmp_path / "target.db", a.ctx.scope), a.manager, "one.enc")


def state(f):
    with closing(f.repo.database.connect()) as db:
        return db.execute("SELECT state FROM recovery_transfers WHERE request_id=?",
                          (f.source.terms.request_id,)).fetchone()[0]


def test_round_trip(flow):
    f = flow
    assert state(f) == "pending"
    assert f.target.accept(f.delivery).status is Status.AUTHORIZED
    assert state(f) == "imported"
    with pytest.raises(Denied):
        f.target.accept(f.delivery)
    f.target.restore(dry_run=True)
    assert not f.repo.snapshot_messages(f.b.account.account_id)
    assert f.target.restore().status is Status.COMPLETED
    assert state(f) == "consumed"
    assert len(f.repo.snapshot_messages(f.b.account.account_id)) == 2
    with pytest.raises(Denied):
        f.target.restore()


@pytest.mark.parametrize("field", ["scope", "target_device", "backup_key", "grant", "snapshot", "signature",
                                   "ciphertext", "oversized", "duplicate"])
def test_reject_before_decap(flow, field, monkeypatch):
    f = flow
    d = f.delivery
    packet = json.loads(d.packet)
    if field in ("grant", "snapshot"):
        d = replace(d, **{field: getattr(d, field) + b" "})
    elif field == "oversized":
        d = replace(d, packet=b"x" * 16385)
    elif field == "duplicate":
        d = replace(d, packet=b'{"signature":"fake",' + d.packet[1:])
    else:
        data = packet if field in ("signature", "ciphertext") else packet["metadata"]["terms"]
        data[field] = "A" + str(data[field]) if field == "scope" else ("B" if data[field][0] == "A" else "A") + data[field][1:]
        d = replace(d, packet=canonical_json_bytes(packet))
    monkeypatch.setattr("client.device._transfer._suite", lambda: pytest.fail("unexpected decapsulation"))
    with pytest.raises(Denied):
        f.target.accept(d)
    assert state(f) == "failed" and f.target._keys.slot is None


def test_restart(flow):
    from uuid import uuid4
    from client.storage.recovery_transfers import TransferLedger

    f = flow
    f.target.accept(f.delivery)
    TransferLedger(f.repo.database, replace(f.b.ctx, login_id=uuid4())).reconcile()
    assert state(f) == "failed"
    with pytest.raises(Denied):
        f.target.restore()
    again = TransferTarget(f.b.endpoint, f.repo, "one.enc", current=lambda *_: True)
    with pytest.raises(Denied):
        again.prove(f.source.terms.encode(), confirmed=True)


def test_collision(flow):
    f = flow
    with closing(f.repo.database.connect()) as db, db:
        db.execute("INSERT INTO recovery_transfer_ids VALUES (?,?)", (f.source.terms.backup_key, "other"))
    with pytest.raises(Denied):
        f.target.accept(f.delivery)
    with closing(f.repo.database.connect()) as db:
        assert db.execute("SELECT request_id FROM recovery_transfer_ids").fetchone()[0] == "other"
    assert state(f) == "failed" and f.target._keys.slot is None


def test_cancel(flow):
    f = flow
    f.target.accept(f.delivery)
    f.target.cancel()
    with pytest.raises(Denied):
        f.target.restore()
    assert state(f) == "failed"


def test_revoke_during_write(flow, monkeypatch):
    f = flow
    f.target.accept(f.delivery)
    save = MessageRepository.save_message_in_transaction

    def revoke(*args):
        result = save(*args)
        f.live = False
        return result

    monkeypatch.setattr(MessageRepository, "save_message_in_transaction", revoke)
    with pytest.raises(Denied):
        f.target.restore()
    assert state(f) == "failed" and not f.repo.snapshot_messages(f.b.account.account_id)


def test_failed_install(flow):
    f = flow
    with closing(f.repo.database.connect()) as db, db:
        db.execute("""CREATE TRIGGER block_install BEFORE UPDATE ON recovery_transfers
                      WHEN NEW.state='imported' BEGIN SELECT RAISE(ABORT,'blocked'); END""")
    with pytest.raises(Denied):
        f.target.accept(f.delivery)
    with closing(f.repo.database.connect()) as db:
        assert not db.execute("SELECT * FROM recovery_transfer_ids").fetchall()
    assert state(f) == "failed" and f.target._keys.slot is None


def test_history(pair, packets, vault_root):
    import os
    from time import time
    from client.device import archive
    from client.device.archive_keys import open_archive
    from client.device.backup_provider import DeviceBackupSecurityProvider
    from client.recovery.adapters.local_storage import LocalFileBackupStorage
    from client.recovery.backup import BackupManager
    from client.recovery.recovery import RecoveryManager
    from client.storage.archives import ArchiveRepository, maintain_archives
    from tests.device.test_recovery_authorization import run

    a, b, _, _ = pair

    def history(device):
        grant = open_archive(device.access, device.ctx, os.urandom(32), "create", lambda: True)
        repo = repository(vault_root / (device.ctx.device_id + ".db"), device.ctx.scope)
        maintain_archives(repo.database, device.ctx, initialize=True)
        return replace(repo, archive=ArchiveRepository(repo.database, grant, lambda *_: True))

    source, target = history(a), history(b)
    message = MessageRepository(source.database, a.ctx.scope).save_message(packets[0])
    grant = source.archive.grant
    captured = int(time()) - 7200
    blob = archive._seal(grant, archive._binding(grant, message, "received"), b"private-text", captured)
    source.archive.save(message, blob)
    security = DeviceBackupSecurityProvider(a.access, authorized=lambda ctx: ctx == a.ctx)
    storage = LocalFileBackupStorage(vault_root / "bound")
    original = BackupManager(source, storage, key_provider=run(security.backup_keys(a.ctx))).create_backup(
        a.account, "copy.enc")
    manager = RecoveryManager(source, storage, key_provider=run(security.restore_keys(a.ctx)))
    f = start(a, b, target, manager, "copy.enc")
    assert f.source.terms.backup_key != original.key_id
    assert grant.active not in f.source.terms.archive_keys
    for raw in (f.delivery.grant, f.delivery.packet, f.delivery.snapshot):
        assert b"private-text" not in raw and grant._keys[grant.active][0] not in raw
    f.target.accept(f.delivery)
    f.target.restore(dry_run=True)
    assert target.archive.read(message.id) is None
    f.target.restore()
    assert target.archive.read(message.id)[:3] == ("received", captured, b"private-text")
    with closing(target.database.connect()) as db:
        row = archive._parse(target.archive._row(db, message.id)[1])
        assert row["origin"] == a.ctx.device_id and row["key"] == target.archive.grant.active


def test_relay_contract(flow, tmp_path):
    from io import BytesIO
    from client.application.context import LoginContext
    from client.config import ClientSettings, ConfigurationError
    from client.device._recovery_wire import digest
    from client.transport.http_client import HttpClient, HttpResponseError, HttpTransportError
    from client.transport.recovery_relay import RecoveryRelay, _LIMIT
    from tests.device.test_recovery_authorization import run

    f = flow
    terms = f.source.terms
    url = terms.scope.server_url

    class Relay:
        body = None
        cancelled = False
        oversize = False

        def open(self, request, *, timeout):
            assert request.full_url == url + "/recovery/transfers/" + terms.grant_id
            token = request.get_header("Authorization")
            status = 200
            if self.cancelled:
                status, body = 410, b"{}"
            elif request.method == "POST":
                assert token == "Bearer source"
                assert set(json.loads(request.data)) == {"grant", "packet", "snapshot"}
                assert self.body is None or self.body == request.data
                self.body = request.data
                body = json.dumps({"ref": digest(f.delivery.grant)}).encode()
            elif request.method == "DELETE":
                self.cancelled = True
                status, body = 204, b""
            else:
                assert token == "Bearer target"
                body = b" " * (_LIMIT + 1) if self.oversize else self.body
            response = BytesIO(body)
            response.status = status
            return response

    mock = Relay()
    settings = ClientSettings(url, "wss://chat.test/ws", tmp_path)
    http = HttpClient(settings, opener=mock)

    def login(device, token):
        return LoginContext(terms.scope, token, device.ctx.login_id, device.ctx.device_id)

    source = RecoveryRelay(http, login(f.a, "source"), f.a.endpoint)
    target = RecoveryRelay(http, login(f.b, "target"), f.b.endpoint)
    # Settings refuse remote plaintext. They allow loopback, which the relay must still refuse.
    with pytest.raises(ConfigurationError):
        replace(settings, rest_url="http://chat.test", ws_url="ws://chat.test/ws")
    loopback = HttpClient(replace(settings, rest_url="http://127.0.0.1", ws_url="ws://127.0.0.1/ws"))
    with pytest.raises(Denied):
        RecoveryRelay(loopback, login(f.a, "source"), f.a.endpoint)
    with pytest.raises(Denied):
        run(source.receive(terms))
    with pytest.raises(Denied):
        run(target.send(terms, f.delivery))
    run(source.send(terms, f.delivery))
    run(source.send(terms, f.delivery))
    assert run(target.receive(terms)) == f.delivery
    mock.oversize = True
    with pytest.raises(HttpTransportError):
        run(target.receive(terms))
    run(source.cancel(terms))
    with pytest.raises(HttpResponseError):
        run(target.receive(terms))


def test_substitute_valid_grant(flow):
    f = flow
    other = start(f.a, f.b, f.repo, f.a.manager, "one.enc")
    with pytest.raises(Denied):
        f.target.accept(other.delivery)
    assert state(f) == "failed"


def test_fake_source(flow):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from client.crypto.serialization import encode_base64
    from client.device._transfer import _SIGN

    packet = json.loads(flow.delivery.packet)
    del packet["signature"]
    sig = Ed25519PrivateKey.generate().sign(_SIGN + canonical_json_bytes(packet))
    packet["signature"] = encode_base64(sig)
    with pytest.raises(Denied):
        flow.target.accept(replace(flow.delivery, packet=canonical_json_bytes(packet)))
    assert flow.target._keys.slot is None


def test_source_cancel_after_accept(flow):
    f = flow
    f.target.accept(f.delivery)
    f.source.cancel()
    with pytest.raises(Denied):
        f.target.restore(dry_run=True)
    assert state(f) == "failed" and f.target._keys.slot is None


def test_expiry(flow, monkeypatch):
    f = flow
    monkeypatch.setattr("client.device._recovery_wire.time", lambda: f.source.terms.expires)
    with pytest.raises(Denied):
        f.target.accept(f.delivery)
    assert state(f) == "failed"


def test_stale_review_and_default_cancel(pair, tmp_path):
    a, b, _, _ = pair
    target = TransferTarget(b.endpoint, repository(tmp_path / "t.db", a.ctx.scope),
                            "one.enc", current=lambda *_: False)
    source = TransferSource(a.endpoint, target.request, a.manager)
    decision = TransferDecision(target, source.terms.encode())
    with pytest.raises(Denied):
        decision.decide(replace(decision.review, target_x="0" * 64), confirmed=True)
    assert decision.decide(decision.review) is None
    with pytest.raises(Denied):
        decision.decide(decision.review, confirmed=True)


def test_signed_corrupt_tag(pair, tmp_path, monkeypatch):
    a, b, _, _ = pair

    class BadCiphertext:
        def encrypt(self, *args, **kwargs):
            raw = _suite().encrypt(*args, **kwargs)
            return raw[:-1] + bytes([raw[-1] ^ 1])

    with monkeypatch.context() as patch:
        patch.setattr("client.device._transfer._suite", BadCiphertext)
        f = start(a, b, repository(tmp_path / "t.db", a.ctx.scope), a.manager, "one.enc")
    with pytest.raises(Denied):
        f.target.accept(f.delivery)
    assert state(f) == "failed" and f.target._keys.slot is None
    with closing(f.repo.database.connect()) as db:
        assert not db.execute("SELECT * FROM recovery_transfer_ids").fetchall()
