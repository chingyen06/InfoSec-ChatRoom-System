"""Explicit isolated TLS acceptance. Run via tests/device/compose.recovery.yml only."""

import asyncio
from contextlib import AsyncExitStack, closing
from dataclasses import replace
from hashlib import sha256
import json
import os
from types import SimpleNamespace
from uuid import uuid4

import pytest
from websockets.asyncio.client import connect as websocket
from websockets.protocol import State

from client.application.context import LoginContext
from client.application.directory import DeviceAvailability, DeviceCandidate
from client.application.recovery_transfer import TransferDecision
from client.config import ClientSettings
from client.device import archive
from client.device.authentication import authenticate_device
from client.device.backup_provider import DeviceBackupSecurityProvider
from client.device.identity import device_fingerprints
from client.device.key_transfer import TransferSource, TransferTarget
from client.device.recovery_authorization import RecoveryAuthority
from client.device.trust import Fingerprints
from client.device.trust_store import TrustStore
from client.domain.context import AccountScope
from client.integrations.device_keys import DeviceKeyAccess
from client.protocol import ProtocolError
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.backup import BackupManager
from client.recovery.models import AccountContext
from client.recovery.recovery import RecoveryManager
from client.storage.messages import MessageRepository
from client.transport.http_client import HttpClient, HttpResponseError
from client.transport.recovery_relay import RecoveryRelay
from tests.device.test_recovery_acceptance import with_history
from tests.device.test_recovery_authorization import Denied, Status, repository
from tests.protocol.test_messaging_adapter import Endpoint, connect


URL = "https://relay:8443"
WS = "wss://relay:8443/ws"
SERVER = "recovery-gate"


async def enroll(root, http, credentials, name):
    token = (await http.request("POST", "/login", json_body=credentials))["access_token"]
    user = await http.request("GET", "/users/" + credentials["username"], token=token)
    scope = AccountScope(URL, user["id"])
    login = LoginContext(scope, token)
    path = root / name
    path.mkdir(mode=0o700)
    access = DeviceKeyAccess(path)
    access.unlock(login.stamp, os.urandom(32))
    material = await access.provision(scope, name)
    body = {"name": name, "x25519_public_key": material.x25519_public_key,
            "ed25519_public_key": material.ed25519_public_key}
    device = (await http.request("POST", "/devices", token=token, json_body=body))["id"]
    identity = await access.bind_device(material, device)
    login = replace(login, device_id=device)
    candidate = DeviceCandidate(device, scope.account_id, name, material.x25519_public_key,
                                material.ed25519_public_key, DeviceAvailability.ACTIVE)
    return SimpleNamespace(access=access, login=login, identity=identity, ctx=login.stamp,
                           account=AccountContext(scope.account_id, device), candidate=candidate,
                           pins=Fingerprints(*device_fingerprints(scope, material)),
                           provider=access.provider_for(login.stamp))


async def online(stack, local, remote, authority, http):
    ctx, peer = local.ctx, remote.ctx.device_id
    ws = await stack.enter_async_context(websocket(f"{WS}?token={local.login.access_token}&device_id={ctx.device_id}"))
    local.ws = ws
    connection = await authenticate_device(ws, ctx, local.identity, local.provider, server_id=SERVER)
    path = local.access.root / ("local-trust-" + ctx.device_id)
    path.mkdir(mode=0o700)
    store = TrustStore(path, ctx.scope, local.access.unlock_source_for(ctx))
    await store.initialize()
    await store.approve(remote.candidate, remote.pins)

    def current(origin, ref, device, policy):
        return (origin == ctx and ref == connection and device == peer and policy == authority
                and ws.state is State.OPEN and local.access.is_unlocked(ctx))

    local.endpoint = local.provider.recovery_endpoint(ctx, peer, authority, current=current)
    local.relay = RecoveryRelay(http, local.login, local.endpoint)


async def make_backup(root, a):
    ctx = a.ctx
    keys = {}
    sender = Endpoint(keys, server=URL)
    receiver = SimpleNamespace(user=ctx.scope.account_id, device=ctx.device_id)
    receiver.relay = Endpoint.relay.__get__(receiver)
    receiver.peer = dict(peer_user_id=receiver.user, peer_device_id=receiver.device)
    keys[(URL, receiver.user, receiver.device)] = await a.provider.load_verification_key(ctx.scope, ctx.device_id)
    receiver.api = await a.provider.create_adapter(a.identity, lambda scope, user, device:
                                                    keys.get((scope.server_url, user, device)))
    try:
        sid = connect(sender, receiver)
        frame = sender.send(receiver, sid=sid)
        value = receiver.api.receive_frame(frame).plaintext
        assert value == b"private-text"
        packet = dict(json.loads(frame)["data"], created_at="2026-12-19T00:00:00Z")
    finally:
        sender.api.close()
        receiver.api.close()
    repo = with_history(repository(root / "source.db", ctx.scope), a.access, ctx, os.urandom(32), True)
    msg = MessageRepository(repo.database, ctx.scope).save_message(packet)
    repo.archive.save(msg, archive._received(repo.archive.grant, msg, value))
    storage = LocalFileBackupStorage(root / "backup")
    security = DeviceBackupSecurityProvider(a.access, authorized=a.access.is_unlocked)
    await security.provision(ctx)
    BackupManager(repo, storage, key_provider=await security.backup_keys(ctx)).create_backup(a.account, "one.enc")
    a.manager = RecoveryManager(repo, storage, key_provider=await security.restore_keys(ctx))
    return msg, sid


async def transfer(a, b, repo, http, operation):
    # Bind the worker's live status to the signed delivery and this authenticated socket.
    active = set()
    target = TransferTarget(b.endpoint, repo, "one.enc", current=lambda terms, ref:
                            (terms.grant_id, ref) in active and b.ws.state is State.OPEN)
    source = await asyncio.to_thread(TransferSource, a.endpoint, target.request, a.manager)
    terms = source.terms
    receiver = TransferDecision(target, terms.encode())
    proof = await asyncio.to_thread(receiver.decide, receiver.review, confirmed=True)
    sender = TransferDecision(source, proof)
    assert sender.review == receiver.review
    sent = await asyncio.to_thread(sender.decide, sender.review, confirmed=True)
    await a.relay.send(terms, sent)
    await a.relay.send(terms, sent)
    delivery = await b.relay.receive(terms)
    assert delivery == sent
    ref = sha256(delivery.grant).hexdigest()
    active.add((terms.grant_id, ref))
    assert (await asyncio.to_thread(target.accept, delivery)).authorization_ref == ref
    if operation == "restore":
        target.restore(dry_run=True)
        assert not repo.snapshot_messages(b.account.account_id)
        assert target.restore().status is Status.COMPLETED
        expected = "consumed"
    else:
        if operation == "cancelled":
            await a.relay.cancel(terms)
        else:
            await http.request("DELETE", "/devices/" + a.ctx.device_id, token=b.login.access_token)
        async with asyncio.timeout(10):
            while active:
                notice = json.loads(await b.ws.recv())
                assert notice["type"] == "error" and notice["code"] == "recovery_" + operation
                active.discard((notice["detail"], ref))
        with pytest.raises(HttpResponseError) as error:
            await b.relay.receive(terms)
        assert error.value.status_code == 410
        with pytest.raises(Denied):
            target.restore()
        expected = "failed"
    with closing(repo.database.connect()) as db:
        row = db.execute("SELECT state FROM recovery_transfers WHERE ref=?", (ref,)).fetchone()
        assert row[0] == expected
        assert not db.execute("SELECT 1 FROM outbox").fetchone()


async def exercise(root):
    http = HttpClient(ClientSettings(URL, WS, root))
    credentials = {"username": "u" + uuid4().hex[:12], "password": os.urandom(16).hex()}
    await http.request("POST", "/register", json_body=credentials)
    lost = await enroll(root, http, credentials, "B1")
    a = await enroll(root, http, credentials, "B2")
    await http.request("DELETE", "/devices/" + lost.ctx.device_id, token=a.login.access_token)
    lost.access.clear()
    b = await enroll(root, http, credentials, "B3")
    assert len({lost.pins, a.pins, b.pins}) == 3
    authority = RecoveryAuthority(a.ctx.scope, str(uuid4()), a.ctx.device_id, a.pins)
    async with AsyncExitStack() as stack:
        await online(stack, a, b, authority, http)
        await online(stack, b, a, authority, http)
        msg, sid = await make_backup(root, a)
        repo = with_history(repository(root / "target.db", b.ctx.scope), b.access, b.ctx, os.urandom(32), True)
        await transfer(a, b, repo, http, "cancelled")
        await transfer(a, b, repo, http, "restore")
        assert repo.archive.read(msg.id)[2:] == (b"private-text", msg)
        assert await b.access.load_identity(b.ctx.scope) == b.identity
        adapter = await b.provider.create_adapter(b.identity, lambda *_: None)
        try:
            with pytest.raises(ProtocolError):
                adapter.get_session_info(sid)
        finally:
            adapter.close()
        await transfer(a, b, repo, http, "revoked")


def test_real_recovery(vault_root):
    assert os.environ.get("SSL_CERT_FILE") == "/cert/relay.pem"
    asyncio.run(exercise(vault_root))
