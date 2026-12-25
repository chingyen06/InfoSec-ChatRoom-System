import asyncio
import json
import os
import secrets
from types import SimpleNamespace
from urllib.request import Request, urlopen
from uuid import UUID, uuid4

import pytest

if os.getenv("RUN_BACKEND_INTEGRATION") != "1":
    pytest.skip("Backend integration tests are opt-in", allow_module_level=True)

from client.application.context import ContextStamp, LoginContext
from client.application.directory import DeviceAvailability, DeviceCandidate
from client.application.recovery_transfer import TransferDecision
from client.config import ClientSettings
from client.device.authentication import authenticate_device
from client.device.backup_provider import DeviceBackupSecurityProvider
from client.device.identity import device_fingerprints
from client.device.key_transfer import TransferSource, TransferTarget
from client.device.recovery_authorization import RecoveryAuthority
from client.device.trust import Fingerprints
from client.device.trust_store import TrustStore
from client.domain.context import AccountScope
from client.integrations.device_keys import DeviceKeyAccess
from client.integrations.recovery_repository import RecoveryRepositoryAdapter
from client.recovery.adapters.local_storage import LocalFileBackupStorage
from client.recovery.backup import BackupManager
from client.recovery.models import AccountContext, RecoveryRequestStatus
from client.recovery.recovery import RecoveryManager
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository
from client.transport.http_client import HttpClient, HttpResponseError
from client.transport.recovery_relay import RecoveryRelay
from client.transport.websocket_backend import connect_websocket
from tests.protocol.test_messaging_adapter import Endpoint, connect

HTTP_BASE_URL = os.getenv("TEST_BACKEND_HTTP_URL", "http://server:8000")
WS_BASE_URL = os.getenv("TEST_BACKEND_WS_URL", "ws://server:8000")
SERVER_ID = os.getenv("SERVER_ID", "infosec-chatroom")
PUBLIC_URL = "https://chat.test"


class TlsTerminator:
    """Client 只接受 HTTPS；測試環境由此轉送到未加密的 Server。"""

    def open(self, request, *, timeout):
        assert request.full_url.startswith(PUBLIC_URL)
        url = HTTP_BASE_URL + request.full_url.removeprefix(PUBLIC_URL)
        return urlopen(Request(url, request.data, dict(request.header_items()), method=request.method), timeout=timeout)


def api(method, path, body=None, token=None):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    data = None if body is None else json.dumps(body).encode()
    with urlopen(Request(HTTP_BASE_URL + path, data, headers, method=method), timeout=10) as response:
        return json.loads(response.read())


async def enroll(root, scope, credentials):
    """登入、註冊裝置，並完成 Server 的 Challenge-Response。"""
    root.mkdir(mode=0o700)
    token = api("POST", "/login", credentials)["access_token"]
    access = DeviceKeyAccess(root)
    setup = ContextStamp(scope, uuid4(), str(uuid4()))
    secret = os.urandom(32)
    access.unlock(setup, secret)
    material = await access.provision(scope, "device")
    keys = {"x25519_public_key": material.x25519_public_key, "ed25519_public_key": material.ed25519_public_key}
    device_id = api("POST", "/devices", {"name": "device", **keys}, token)["id"]
    context = ContextStamp(scope, uuid4(), device_id)
    access.unlock(context, secret)
    identity = await access.bind_device(material, device_id)
    provider = access.provider_for(context)
    trust_root = root / f"local-trust-{device_id}"
    trust_root.mkdir(mode=0o700)
    trust = TrustStore(trust_root, scope, access.unlock_source_for(context))
    await trust.initialize()
    websocket = await connect_websocket(
        f"{WS_BASE_URL}/ws?token={token}&device_id={device_id}", open_timeout=5, close_timeout=3
    )
    connection = await authenticate_device(websocket, context, identity, provider, server_id=SERVER_ID)
    return SimpleNamespace(
        context=context,
        access=access,
        provider=provider,
        trust=trust,
        token=token,
        websocket=websocket,
        connection=connection,
        pins=Fingerprints(*device_fingerprints(scope, material)),
        candidate=DeviceCandidate(device_id, scope.account_id, "device", *keys.values(), DeviceAvailability.ACTIVE),
        account=AccountContext(UUID(scope.account_id), device_id),
    )


def repository(path, scope):
    database = LocalDatabase(path)
    MessageRepository(database, scope).save_account("owner")
    return RecoveryRepositoryAdapter(database, scope)


def messages_for(account_id):
    keys = {}
    sender, receiver = Endpoint(keys), Endpoint(keys, user=account_id)
    try:
        session = connect(sender, receiver)
        return [
            dict(json.loads(sender.send(receiver, sid=session))["data"], created_at="2026-12-19T00:00:00Z")
            for _ in range(2)
        ]
    finally:
        sender.api.close()
        receiver.api.close()


async def prepare(root):
    credentials = {"username": "u" + uuid4().hex[:12], "password": secrets.token_hex(16)}
    account_id = api("POST", "/register", credentials)["id"]
    scope = AccountScope(PUBLIC_URL, account_id)
    source = await enroll(root / "source", scope, credentials)
    target = await enroll(root / "target", scope, credentials)
    authority = RecoveryAuthority(scope, str(uuid4()), source.context.device_id, source.pins)
    http = HttpClient(ClientSettings(PUBLIC_URL, "wss://chat.test/ws", root), opener=TlsTerminator())
    for local, peer in ((source, target), (target, source)):
        await local.trust.approve(peer.candidate, peer.pins)
        local.endpoint = local.provider.recovery_endpoint(
            local.context, peer.context.device_id, authority, current=lambda *_: True
        )
        login = LoginContext(scope, local.token, local.context.login_id, local.context.device_id)
        local.relay = RecoveryRelay(http, login, local.endpoint)
    security = DeviceBackupSecurityProvider(source.access, authorized=lambda context: context == source.context)
    await security.provision(source.context)
    history = repository(root / "source.db", scope)
    history.import_messages_atomic(
        source.account.account_id, [history.encode_message(message) for message in messages_for(account_id)]
    )
    storage = LocalFileBackupStorage(root / "backup")
    backup_keys = await security.backup_keys(source.context)
    BackupManager(history, storage, key_provider=backup_keys).create_backup(source.account, "one.enc")
    source.manager = RecoveryManager(history, storage, key_provider=await security.restore_keys(source.context))
    target.repository = repository(root / "target.db", scope)
    return source, target


def negotiate(source, target):
    """雙方離線確認並簽署一份新的授權。"""
    holder = SimpleNamespace()
    receiver = TransferTarget(
        target.endpoint, target.repository, "one.enc", current=lambda *args: holder.sender.current(*args)
    )
    holder.sender = TransferSource(source.endpoint, receiver.request, source.manager)
    accepting = TransferDecision(receiver, holder.sender.terms.encode())
    approving = TransferDecision(holder.sender, accepting.decide(accepting.review, confirmed=True))
    return holder.sender.terms, approving.decide(approving.review, confirmed=True), receiver


async def rejected(call, status):
    with pytest.raises(HttpResponseError) as error:
        await call
    assert error.value.status_code == status


async def scenario(root):
    source, target = await prepare(root)
    try:
        terms, delivery, receiver = negotiate(source, target)
        await rejected(target.relay.receive(terms), 404)
        await source.relay.send(terms, delivery)
        await source.relay.send(terms, delivery)
        received = await target.relay.receive(terms)
        assert received == delivery
        assert receiver.accept(received).status is RecoveryRequestStatus.AUTHORIZED
        assert receiver.restore().status is RecoveryRequestStatus.COMPLETED
        assert len(target.repository.snapshot_messages(target.account.account_id)) == 2

        terms, delivery, _ = negotiate(source, target)
        await source.relay.send(terms, delivery)
        await target.relay.cancel(terms)
        for device in (source, target):
            notice = json.loads(await asyncio.wait_for(device.websocket.recv(), 5))
            assert (notice["code"], notice["detail"]) == ("recovery_cancelled", terms.grant_id)
        await rejected(target.relay.receive(terms), 410)
        await rejected(source.relay.send(terms, delivery), 410)

        terms, delivery, _ = negotiate(source, target)
        await source.relay.send(terms, delivery)
        await asyncio.to_thread(api, "DELETE", f"/devices/{source.context.device_id}", None, target.token)
        await rejected(target.relay.receive(terms), 410)
    finally:
        await source.websocket.close()
        await target.websocket.close()


def test_real_client_transfer_through_relay(tmp_path):
    asyncio.run(scenario(tmp_path))
