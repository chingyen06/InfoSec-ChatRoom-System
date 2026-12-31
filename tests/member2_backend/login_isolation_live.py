"""Real TLS three-client login/device revocation matrix, with no substitute providers."""

import asyncio
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch
from urllib.parse import urlencode
from uuid import uuid4

import pytest

from client.application.auth import AuthState
from client.application.formal import formal_application
from client.application.handshake_events import HandshakeFailure
from client.application.handshakes import HandshakeError
from client.application.lifecycle import LifecycleStatus
from client.config import ClientSettings
from client.storage.outbox import OutboxRepository
from client.transport.http_client import HttpClient, HttpResponseError
from client.transport.websocket_backend import WebSocketFailure, connect_websocket
from tests.member2_backend.peer_revocation_live import PeerGate
from tests.member2_backend.renewal_flow import URL, WS, SERVER, establish, exchange


@dataclass(repr=False)
class Probe:
    imported_login: object = None
    imports: int = 0
    real_logins: int = 0
    authenticated: int = 0
    closes: list = field(default_factory=list)
    sockets: list = field(default_factory=list)
    writes: dict = field(default_factory=dict)

    def client(self, settings):
        probe = self

        class ObservedHttp(HttpClient):
            async def request(self, method, path, **kwargs):
                if method == "POST" and path == "/login":
                    if probe.imported_login is not None:
                        # Test-only import of a REAL, unmodified Server-issued token.
                        # The normal UI does not have a token-sharing feature.
                        response, probe.imported_login = probe.imported_login, None
                        probe.imports += 1
                        return response
                    probe.real_logins += 1
                return await super().request(method, path, **kwargs)

        return ObservedHttp(settings)

    async def connector(self, url, **options):
        probe = self

        class ObservedGate(PeerGate):
            async def recv(self):
                try:
                    raw = await super().recv()
                except WebSocketFailure as error:
                    if error.close_code is not None:
                        probe.closes.append(error.close_code)
                    raise
                if json.loads(raw).get("type") == "auth_ok":
                    probe.authenticated += 1
                return raw

            async def send(self, raw):
                await super().send(raw)
                frame = json.loads(raw)
                if frame.get("type") == "message":
                    device = frame["data"]["recipient_device_id"]
                    probe.writes[device] = probe.writes.get(device, 0) + 1

        socket = ObservedGate(await connect_websocket(url, **options))
        self.sockets.append(socket)
        return socket


@dataclass(repr=False)
class Local:
    app: object
    settings: ClientSettings
    username: str
    password: str
    secret: bytes
    context: object
    pins: object
    probe: Probe
    initial_authentications: int = 0
    initial_connections: int = 0
    initial_closes: list = field(default_factory=list)

    def peer_tuple(self):
        return self.app, self.username, self.context.scope.account_id, self.context

    def token(self):
        return self.app._auth.current_session.context.access_token

    def checkpoint(self):
        self.initial_authentications = self.probe.authenticated
        self.initial_connections = len(self.probe.sockets)
        self.initial_closes = list(self.probe.closes)


async def until(predicate, timeout=25):
    async def wait():
        while not predicate():
            await asyncio.sleep(.02)
    await asyncio.wait_for(wait(), timeout)


async def enroll(root, cleanup, *, account=None, share=None):
    probe = Probe()
    if share is not None:
        probe.imported_login = {"access_token": share.token(), "token_type": "bearer",
            "expires_in": max(1, int(share.app._auth._expires_at - time.monotonic()))}
    settings = ClientSettings(URL, WS, root)
    app = formal_application(settings, server_id=SERVER, client_factory=probe.client)
    cleanup.push_async_callback(app.close)
    if account is None:
        username, password = "i" + uuid4().hex[:12], secrets.token_hex(16)
        await app.register(URL, username, password)
    else:
        username, password = account
    await app.login(URL, username, password)
    secret = secrets.token_bytes(32)
    await app.create_device_keys("login-isolation", secret)
    context = (await app.initialize_device()).context
    pins = (await app.initialize_trust(origin=context)).value.local_fingerprints
    return Local(app, settings, username, password, secret, context, pins, probe)


async def approve(local, remote):
    inspected = (await local.app.inspect_device_trust(remote.username, remote.context.device_id,
                                                     origin=local.context)).value
    approved = await local.app.approve_device_trust(inspected.ticket, remote.pins,
                                                   confirmed=True, origin=local.context)
    assert approved.value.row.state == "trusted"


async def connect(local):
    with patch("client.device.integration.connect_websocket", local.probe.connector):
        assert (await local.app.start_messaging()).status is LifecycleStatus.CONNECTED


async def prepare_three(root, cleanup, *, same_account=False, shared_login=False):
    a = await enroll(root / "alice", cleanup)
    b = await enroll(root / "bob", cleanup)
    c = await enroll(root / "carol", cleanup,
        account=(b.username, b.password) if same_account else None, share=b if shared_login else None)
    assert len({local.context.device_id for local in (a, b, c)}) == 3
    if same_account:
        assert b.context.scope.account_id == c.context.scope.account_id
        assert (b.token() == c.token()) is shared_login
    for local, remote in ((a, b), (b, a)):
        await approve(local, remote)
    for local in (a, b, c):
        await connect(local)
    # Trust belongs to a full peer user/device, and to this local device's store.
    # Neither A's approval of B nor B's approval of A approves C.
    for local, remote in ((a, c), (c, a)):
        with pytest.raises(HandshakeError) as failure:
            await local.app.prepare_peer(remote.username, remote.context.device_id)
        assert failure.value.reason is HandshakeFailure.UNTRUSTED
    ab = await establish(a.peer_tuple(), b.peer_tuple())
    await exchange(a.peer_tuple(), b.peer_tuple(), ab)
    # Trust approval intentionally retires the current Application runtime.
    # Finish setup through the same explicit stop/start sequence as the UI.
    for local in (a, b, c):
        await local.app.stop_messaging()
    for local, remote in ((a, c), (c, a)):
        await approve(local, remote)
    for local in (a, b, c):
        await connect(local)
        local.checkpoint()
    ab = await establish(a.peer_tuple(), b.peer_tuple())
    ac = await establish(a.peer_tuple(), c.peer_tuple())
    await exchange(a.peer_tuple(), b.peer_tuple(), ab)
    await exchange(a.peer_tuple(), c.peer_tuple(), ac)
    return a, b, c, ab, ac


async def revoke_with_pending(a, b, owner, sid):
    gate = a.probe.sockets[-1]
    gate.blocked_device = b.context.device_id
    local_id = str(uuid4())
    task = asyncio.create_task(a.app.chat_send(local_id=local_id, session_id=sid,
        peer_user_id=b.context.scope.account_id, peer_device_id=b.context.device_id, text="pending revoked target"))
    repository = OutboxRepository(a.app._database, a.context.scope, a.app._device_integrations.key_access.root)
    try:
        await asyncio.wait_for(gate.entered.wait(), 15)
        before = repository.get(local_id, a.context.device_id)
        # A separate HTTP caller observes the genuine response even when the
        # owner's normal Application correctly cancels jobs on login invalidation.
        result = await HttpClient(owner.settings).request("DELETE", "/devices/" + b.context.device_id,
                                                        token=owner.token())
        assert result["status"] == "revoked"
    finally:
        gate.release.set()
        await asyncio.wait_for(task, 30)
    await until(lambda: b.probe.sockets[-1].closed)
    after = repository.get(local_id, a.context.device_id)
    assert before.frame_json == after.frame_json
    assert (before.sequence, before.attempt_count) == (after.sequence, after.attempt_count)
    assert after.attempt_count == 1 and after.server_message_id is None
    assert after.state.value in ("sending", "unknown")
    assert b.probe.closes[len(b.initial_closes):] == [4403]
    assert b.app._messaging.view.status is LifecycleStatus.DEVICE_UNAVAILABLE
    assert not b.app._messaging.session_snapshots()
    return repository, local_id, before


async def assert_token(local, token, *, valid):
    try:
        result = await HttpClient(local.settings).request("GET", "/devices", token=token)
    except HttpResponseError as error:
        assert not valid and error.status_code == 401
        return None
    assert valid
    return result


async def assert_survivors(a, c, sid, runs, original_contexts, pending):
    repository, local_id, before = pending
    for local, run, original in zip((a, c), runs, original_contexts):
        assert local.app._auth.current_session.context.stamp == original
        assert local.app._messaging._run is run and run.alive
        assert run.handshake._sessions[sid].state == "active"
        assert local.probe.authenticated == local.initial_authentications
        assert len(local.probe.sockets) == local.initial_connections and local.probe.closes == local.initial_closes
    await exchange(a.peer_tuple(), c.peer_tuple(), sid)
    await exchange(c.peer_tuple(), a.peer_tuple(), sid)
    after = repository.get(local_id, a.context.device_id)
    assert (after.frame_json, after.sequence, after.attempt_count) == (before.frame_json, before.sequence, 1)
    assert after.server_message_id is None
    assert (await c.app.chat_updates()).value.view.status is LifecycleStatus.CONNECTED


async def independent(root, *, same_account):
    async with AsyncExitStack() as cleanup:
        a, b, c, ab, ac = await prepare_three(root, cleanup, same_account=same_account)
        old_b, old_c = b.token(), c.token()
        runs = [local.app._messaging._run for local in (a, c)]
        contexts = [local.app._auth.current_session.context.stamp for local in (a, c)]
        pending = await revoke_with_pending(a, b, c if same_account else b, ab)
        await assert_token(b, old_b, valid=False)
        devices = await assert_token(c, old_c, valid=True)
        if same_account:
            assert {item["id"]: item["status"] for item in devices}[b.context.device_id] == "revoked"
            assert {item["id"]: item["status"] for item in devices}[c.context.device_id] == "active"
        await assert_survivors(a, c, ac, runs, contexts, pending)
        return {"same_account": same_account, "independent_logins": True, "separate_device_trust": True,
                "target_close_4403": True, "survivor_runtime_and_session_unchanged": True,
                "bidirectional_survivor_messages": True, "pending_target_not_resent": True}


async def shared(root):
    async with AsyncExitStack() as cleanup:
        a, b, c, ab, ac = await prepare_three(root, cleanup, same_account=True, shared_login=True)
        assert c.probe.imports == 1 and c.probe.real_logins == 0
        old_shared = c.token()
        survivor_run = a.app._messaging._run
        pending = await revoke_with_pending(a, b, c, ab)
        await until(lambda: c.app._auth.state is AuthState.REAUTH_REQUIRED)
        assert c.probe.closes[len(c.initial_closes):] == [4401]
        assert not c.app._messaging.session_snapshots()
        assert c.probe.imports == 1 and c.probe.real_logins == 0
        await assert_token(c, old_shared, valid=False)
        assert a.app._messaging._run is survivor_run and survivor_run.alive
        assert a.probe.closes == a.initial_closes and a.probe.authenticated == a.initial_authentications
        await assert_token(a, a.token(), valid=True)
        # Explicit password login creates a NEW Server LoginSession. C is not revoked.
        await c.app.login(URL, c.username, c.password)
        assert c.token() != old_shared
        await c.app.unlock_device_keys(c.secret)
        c.context = (await c.app.initialize_device()).context
        await connect(c)
        assert c.probe.real_logins == 1 and c.probe.imports == 1
        assert c.probe.authenticated == c.initial_authentications + 1
        fresh = await establish(c.peer_tuple(), a.peer_tuple())
        assert fresh != ac
        await exchange(a.peer_tuple(), c.peer_tuple(), fresh)
        assert a.app._messaging._run is survivor_run
        repository, local_id, before = pending
        after = repository.get(local_id, a.context.device_id)
        assert after.frame_json == before.frame_json and after.attempt_count == 1 and after.server_message_id is None
        return {"shared_real_server_token_import": True, "target_close_4403": True, "same_login_other_device_close_4401": True,
                "unrelated_account_survives": True, "explicit_new_login_original_device": True,
                "fresh_session_bidirectional": True, "no_automatic_login_or_resend": True}


async def unbound(root):
    async with AsyncExitStack() as cleanup:
        a, b, c, ab, ac = await prepare_three(root, cleanup, same_account=True)
        http = HttpClient(c.settings)
        tokens = []
        for _ in range(2):
            payload = await http.request("POST", "/login", json_body={"username": c.username, "password": c.password})
            tokens.append(payload["access_token"])
        other = await HttpClient(a.settings).request("POST", "/login", json_body={"username": a.username, "password": a.password})
        bare = await connect_websocket(WS + "?" + urlencode({"token": tokens[0]}), open_timeout=10, close_timeout=5)
        cleanup.push_async_callback(bare.close)
        pending_socket = await connect_websocket(WS + "?" + urlencode({"token": tokens[1], "device_id": c.context.device_id}),
                                                open_timeout=10, close_timeout=5)
        cleanup.push_async_callback(pending_socket.close)
        assert json.loads(await asyncio.wait_for(pending_socket.recv(), 5))["type"] == "auth_challenge"
        for token in tokens:
            await assert_token(c, token, valid=True)
        # Pending/no-device sockets must not receive messages for authenticated C.
        await exchange(a.peer_tuple(), c.peer_tuple(), ac)
        for raw in (bare, pending_socket):
            with pytest.raises(asyncio.TimeoutError):
                await asyncio.wait_for(raw.recv(), .25)
        runs = [local.app._messaging._run for local in (a, c)]
        contexts = [local.app._auth.current_session.context.stamp for local in (a, c)]
        pending = await revoke_with_pending(a, b, c, ab)
        for raw in (bare, pending_socket):
            with pytest.raises(WebSocketFailure) as closed:
                await asyncio.wait_for(raw.recv(), 10)
            assert closed.value.close_code == 4401
        for token in tokens:
            await assert_token(c, token, valid=False)
        await assert_token(a, other["access_token"], valid=True)
        await assert_survivors(a, c, ac, runs, contexts, pending)
        return {"unbound_same_account_tokens_invalidated": 2, "unbound_and_challenge_pending_close_4401": True,
                "no_message_delivery_before_authentication": True, "other_account_unbound_login_survives": True,
                "authenticated_other_device_runtime_and_session_survive": True}


async def exercise(case, root):
    loop = asyncio.get_running_loop()
    errors = []
    previous = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, _context: errors.append(True))
    try:
        if case == "distinct-accounts":
            result = await independent(root, same_account=False)
        elif case == "same-account-devices":
            result = await independent(root, same_account=True)
        elif case == "shared-login":
            result = await shared(root)
        else:
            result = await unbound(root)
        await asyncio.sleep(0)
        assert not errors, "Unhandled background operation"
        return result
    finally:
        loop.set_exception_handler(previous)


@pytest.mark.parametrize("case", ["distinct-accounts", "same-account-devices", "shared-login", "unbound-logins"])
def test_real_tls_login_device_isolation(case):
    assert os.environ.get("M2_LOGIN_ISOLATION_TLS_FIXTURE") == "1", "Use only the disposable login isolation Compose overlay"
    assert os.environ.get("SSL_CERT_FILE") == "/cert/relay.pem"
    with TemporaryDirectory(prefix="m252b-isolation-") as directory:
        result = asyncio.run(asyncio.wait_for(exercise(case, Path(directory)), timeout=240))
    print(json.dumps({"case": case, **result}, sort_keys=True), flush=True)
