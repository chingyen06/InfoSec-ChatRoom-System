"""Opt-in real TLS faults, socket aborts and immutable Outbox recovery checks."""

import asyncio
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from hashlib import sha256
import json
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import time
from unittest.mock import patch
from urllib.request import ProxyHandler, Request, build_opener
from uuid import uuid4

import pytest

from client.application.auth import AuthState
from client.application.context import ApplicationContractError
from client.application.events import ConnectionChanged, ConnectionState
from client.application.formal import formal_application
from client.application.handshakes import HandshakeError
from client.application.lifecycle import LifecycleStatus
from client.config import ClientSettings
from client.storage.outbox import OutboxRepository, OutboxState
from client.transport.http_client import HttpClient, HttpResponseError
from client.transport.websocket_backend import WebSocketFailure, connect_websocket
from tests.member2_backend.login_isolation_live import Local, approve, connect
from tests.member2_backend.renewal_flow import URL, WS, SERVER, establish


@dataclass(repr=False)
class NetworkProbe:
    real_logins: int = 0
    authenticated: int = 0
    closes: list = field(default_factory=list)
    sockets: list = field(default_factory=list)
    attempts: list = field(default_factory=list)
    connection_ids: list = field(default_factory=list)
    frames: list = field(default_factory=list)
    refresh_codes: list = field(default_factory=list)
    hold_echo: bool = False
    drop_echo: bool = False
    abort_each_auth: bool = False
    device_id: str | None = None
    echo_arrived: object = field(default_factory=asyncio.Event)
    release_echo: object = field(default_factory=asyncio.Event)

    def client(self, settings):
        probe = self

        class ObservedHttp(HttpClient):
            async def request(self, method, path, **kwargs):
                if method == "POST" and path == "/login":
                    probe.real_logins += 1
                refresh = method == "POST" and path == "/login/refresh"
                try:
                    result = await super().request(method, path, **kwargs)
                except HttpResponseError as error:
                    if refresh:
                        probe.refresh_codes.append(error.status_code)
                    raise
                if refresh:
                    probe.refresh_codes.append(200)
                return result

        return ObservedHttp(settings)

    async def connector(self, url, **options):
        self.attempts.append(time.monotonic())
        socket = NetworkSocket(await connect_websocket(url, **options), self)
        self.sockets.append(socket)
        return socket


class NetworkSocket:
    def __init__(self, raw, probe):
        self.raw, self.probe, self.closed = raw, probe, False

    def abort(self):
        # Actual TCP abort, not a fabricated WebSocketFailure or altered crypto call.
        transport = getattr(self.raw._connection, "transport", None)
        if transport is not None:
            transport.abort()

    async def recv(self):
        while True:
            try:
                raw = await self.raw.recv()
            except WebSocketFailure as error:
                if error.close_code is not None:
                    self.probe.closes.append(error.close_code)
                raise
            frame = json.loads(raw)
            if frame.get("type") == "auth_ok":
                self.probe.authenticated += 1
                self.probe.connection_ids.append(frame["data"]["connection_id"])
                if self.probe.abort_each_auth:
                    asyncio.get_running_loop().call_later(.02, self.abort)
            if (self.probe.hold_echo and frame.get("type") == "message"
                    and frame.get("data", {}).get("sender_device_id") == self.probe.device_id):
                self.probe.hold_echo = False
                self.probe.echo_arrived.set()
                await self.probe.release_echo.wait()
                if self.probe.drop_echo:
                    continue
            return raw

    async def send(self, raw):
        await self.raw.send(raw)
        if json.loads(raw).get("type") == "message":
            self.probe.frames.append(raw)

    async def close(self):
        self.closed = True
        await self.raw.close()


class Events:
    def __init__(self):
        self.items = []

    def publish(self, event):
        self.items.append(event)


async def control(**body):
    def call():
        request = Request(URL + "/_m2/network", data=json.dumps(body).encode(), method="POST",
            headers={"Content-Type": "application/json", "X-M2-Control": os.environ["M2_NETWORK_CONTROL"]})
        with build_opener(ProxyHandler({})).open(request, timeout=10) as response:
            return json.load(response)
    return await asyncio.to_thread(call)


async def until(predicate, timeout=25):
    async def wait():
        while not predicate():
            await asyncio.sleep(.025)
    await asyncio.wait_for(wait(), timeout)


async def status_until(selector, predicate, timeout=45):
    async def wait():
        while True:
            result = await control(op="status", **selector)
            if predicate(result):
                return result
            await asyncio.sleep(.1)
    return await asyncio.wait_for(wait(), timeout)


async def enroll(root, cleanup):
    probe = NetworkProbe()
    settings = ClientSettings(URL, WS, root)
    app = formal_application(settings, server_id=SERVER, client_factory=probe.client)
    cleanup.push_async_callback(app.close)
    username, password, secret = "n" + uuid4().hex[:12], secrets.token_hex(16), secrets.token_bytes(32)
    await app.register(URL, username, password)
    await app.login(URL, username, password)
    await app.create_device_keys("network-gate", secret)
    context = (await app.initialize_device()).context
    probe.device_id = context.device_id
    pins = (await app.initialize_trust(origin=context)).value.local_fingerprints
    return Local(app, settings, username, password, secret, context, pins, probe)


async def pair(root, cleanup):
    a, b = await enroll(root / "alice", cleanup), await enroll(root / "bob", cleanup)
    await approve(a, b)
    await approve(b, a)
    await connect(a)
    await connect(b)
    sid = await establish(a.peer_tuple(), b.peer_tuple())
    return a, b, sid


def repository(local):
    return OutboxRepository(local.app._database, local.context.scope, local.app._device_integrations.key_access.root)


def remaining(local, remote):
    return local.app._messaging._run.handshake._keys.remaining(remote.context.scope.account_id, remote.context.device_id)


async def delivered(sender, receiver, sid):
    identifier, text = str(uuid4()), "真 TLS 故障驗收 " + uuid4().hex
    await sender.app.chat_send(local_id=identifier, session_id=sid, peer_user_id=receiver.context.scope.account_id,
                              peer_device_id=receiver.context.device_id, text=text)
    store = repository(sender)
    await until(lambda: store.get(identifier, sender.context.device_id).state is OutboxState.STORED)
    row = store.get(identifier, sender.context.device_id)
    async def readable():
        while (await receiver.app.local_content(row.server_message_id)).value.plaintext != text.encode():
            await asyncio.sleep(.025)
    await asyncio.wait_for(readable(), 15)
    return row


async def held_echo(a, b, sid):
    a.probe.hold_echo = True
    a.app._messaging._run.outbox._timeout = .15  # Local confirmation only, never a cryptographic deadline.
    identifier = str(uuid4())
    await a.app.chat_send(local_id=identifier, session_id=sid, peer_user_id=b.context.scope.account_id,
                         peer_device_id=b.context.device_id, text="confirmation may arrive later")
    await asyncio.wait_for(a.probe.echo_arrived.wait(), 10)
    store = repository(a)
    await until(lambda: store.get(identifier, a.context.device_id).state is OutboxState.UNKNOWN)
    return store, identifier, store.get(identifier, a.context.device_id)


def same_packet(before, after):
    assert (before.frame_json, before.session_id, before.sequence, before.attempt_count) == (
        after.frame_json, after.session_id, after.sequence, after.attempt_count)


async def bare_transport(root, cleanup, *, flap=False, rate=False, cancel=False):
    a = await enroll(root, cleanup)
    services = a.app._device_integrations
    await services.prepare(a.context)
    events = Events()
    transport = services.transport_factory(a.settings, event_sink=events)
    cleanup.push_async_callback(transport.close)
    if rate or cancel:
        await control(op="upgrade", device_id=a.context.device_id, status=429, count=1,
                      retry_after=30 if cancel else 2)
    a.probe.abort_each_auth = flap
    with patch("client.device.integration.connect_websocket", a.probe.connector):
        connecting = asyncio.create_task(transport.connect(a.app._auth.current_session.context))
        if cancel:
            await status_until({"device_id": a.context.device_id}, lambda result: len(result["events"]) == 1, timeout=10)
            started = time.monotonic()
            await asyncio.wait_for(transport.close(), 2)
            result = (await asyncio.gather(connecting, return_exceptions=True))[0]
            assert isinstance(result, (WebSocketFailure, asyncio.CancelledError))
            assert len(a.probe.attempts) == 1 and a.probe.authenticated == 0
            return {"stop_interrupts_retry_after": True, "stop_seconds": round(time.monotonic() - started, 3)}
        try:
            await connecting
        except WebSocketFailure:
            assert flap
        if flap:
            await until(lambda: transport._run.ended.is_set(), timeout=40)
            assert transport._run.failure.kind == "retries_exhausted"
            assert len(a.probe.attempts) == len(transport._delays) + 1 == 5
            assert a.probe.authenticated == len(set(a.probe.connection_ids)) == 5
            return {"bounded_connections": 5, "fresh_device_authentications": 5, "message_replays": len(a.probe.frames)}
        if rate:
            stats = await control(op="status", device_id=a.context.device_id)
            assert [event["status"] for event in stats["events"]] == [429, 200]
            gap = stats["events"][1]["at"] - stats["events"][0]["at"]
            assert gap >= 1.95
            assert a.probe.authenticated == 1 and len(a.probe.attempts) == 2
            return {"real_tls_upgrade_429": True, "retry_gap_seconds": round(gap, 3), "device_authentications": 1}
        await until(lambda: a.probe.authenticated == 1)
        a.probe.sockets[-1].abort()
        await until(lambda: a.probe.authenticated == 2 and transport._run.socket is not None)
        assert len(set(a.probe.connection_ids)) == 2 and len(a.probe.attempts) == 2
        assert a.probe.real_logins == 1 and not a.probe.frames
        assert sum(isinstance(event, ConnectionChanged) and event.state is ConnectionState.CONNECTED
                   for event in events.items) == 2
        return {"real_tcp_abort": True, "fresh_device_authentications": 2, "automatic_password_retries": 0}


async def application_abort(root, cleanup):
    a, b, sid = await pair(root, cleanup)
    await delivered(a, b, sid)
    old = a.app._messaging._run
    store, identifier, before = await held_echo(a, b, sid)
    old_connections = len(a.probe.attempts)
    a.probe.drop_echo = True
    a.probe.sockets[-1].abort()
    a.probe.release_echo.set()
    await until(lambda: a.app._messaging.view.status is LifecycleStatus.CONNECTION_LOST)
    await asyncio.sleep(.8)
    assert not old.alive and not old.plaintext
    assert len(a.probe.attempts) == old_connections
    assert a.probe.real_logins == 1
    same_packet(before, store.get(identifier, a.context.device_id))
    await connect(a)  # Explicit Application reconnect, not an automatic Session restore.
    assert a.probe.authenticated == 2 and len(set(a.probe.connection_ids)) == 2
    assert a.app._messaging._run is not old
    fresh = await establish(a.peer_tuple(), b.peer_tuple())
    assert fresh != sid
    await delivered(a, b, fresh)
    await delivered(b, a, fresh)
    after = store.get(identifier, a.context.device_id)
    same_packet(before, after)
    assert after.state is OutboxState.UNKNOWN and after.attempt_count == 1
    assert a.probe.frames.count(before.frame_json) == 1
    return {"application_retires_lost_runtime": True, "explicit_reconnect_fresh_auth_and_session": True,
            "unknown_packet_unchanged": True, "automatic_old_packet_replays": 0}


async def late_echo(root, cleanup, *, revoke=False):
    a, b, sid = await pair(root, cleanup)
    await delivered(b, a, sid)
    original_run = a.app._messaging._run
    store, identifier, before = await held_echo(a, b, sid)
    if revoke:
        view = (await a.app.peer_revocation_view(b.context.scope.account_id, b.context.device_id, origin=a.context)).value
        result = await a.app.revoke_peer_trust(view.ticket, confirmed=True, origin=a.context)
        assert result.value.accepted and result.value.trust
    a.probe.release_echo.set()
    await until(lambda: store.get(identifier, a.context.device_id).state is OutboxState.STORED)
    after = store.get(identifier, a.context.device_id)
    same_packet(before, after)
    assert a.probe.frames.count(before.frame_json) == 1
    assert a.app._messaging._run is original_run and original_run.alive
    if revoke:
        assert not a.app._revocation_policy.allowed(a.context, b.context.scope.account_id, b.context.device_id)
        assert sid not in original_run.handshake._sessions and not original_run.plaintext
        with pytest.raises(ApplicationContractError):
            await a.app.retry_message(identifier)
        assert (await a.app.local_content(after.server_message_id)).value.plaintext is None
    else:
        await delivered(a, b, sid)
    return {"unknown_to_stored_by_exact_echo": True, "original_packet_unchanged": True,
            "attempts": after.attempt_count, "revocation_not_undone": revoke}


async def pacing(root, cleanup):
    a, b, sid = await pair(root, cleanup)
    quota = await control(op="quota", user_id=a.context.scope.account_id, device_id=a.context.device_id, reservations=240)
    assert quota["last_delay"] > 1 and quota["rate"] == 20 and quota["burst"] == 200
    a.app._messaging._run.outbox._timeout = .15
    identifier = str(uuid4())
    await a.app.chat_send(local_id=identifier, session_id=sid, peer_user_id=b.context.scope.account_id,
                         peer_device_id=b.context.device_id, text="real pacer delays the encrypted packet")
    store = repository(a)
    before = store.get(identifier, a.context.device_id)
    await until(lambda: store.get(identifier, a.context.device_id).state is OutboxState.UNKNOWN)
    await until(lambda: store.get(identifier, a.context.device_id).state is OutboxState.STORED)
    same_packet(before, store.get(identifier, a.context.device_id))
    assert a.probe.frames.count(before.frame_json) == 1
    await delivered(b, a, sid)
    return {"real_default_pacer": True, "reserved_slots": 240, "actual_test_ciphertexts": 1,
            "unknown_to_stored": True, "attempts": before.attempt_count}


async def directory_fault(root, cleanup, *, rate=False, expire=False):
    a, b, sid = await pair(root, cleanup)
    original = a.app._messaging._run
    selector = {"path": "/users/" + b.username + "/devices"}
    assert original.handshake._keys._ttl == 60
    await control(op="http", **selector, status=429 if rate else 503, count=-1 if expire else 1,
                  retry_after=2 if rate else 0)
    if expire:
        await until(lambda: sid not in original.handshake._sessions, timeout=80)
        assert a.app._messaging._run is original and original.alive
        assert remaining(a, b) == 0 and (b.context.scope.account_id, b.context.device_id) not in original.handshake._renewals
        await control(op="http", **selector, status=200, count=0)
        await asyncio.sleep(.5)
        assert sid not in original.handshake._sessions
        fresh = await establish(a.peer_tuple(), b.peer_tuple())
        assert fresh != sid
        await delivered(a, b, fresh)
        return {"lease_seconds": 60, "outage_did_not_extend_lease": True,
                "no_automatic_old_session_revival": True, "explicit_fresh_handshake": True}
    stats = await status_until(selector, lambda result: len(result["events"]) >= 2)
    await until(lambda: remaining(a, b) > 45)
    assert a.app._messaging._run is original and original.handshake._sessions[sid].state == "active"
    assert [event["status"] for event in stats["events"][:2]] == ([429, 200] if rate else [503, 200])
    gap = stats["events"][1]["at"] - stats["events"][0]["at"]
    assert gap >= (1.95 if rate else .95)
    await delivered(a, b, sid)
    await delivered(b, a, sid)
    return {"real_tls_http_status": 429 if rate else 503, "retry_gap_seconds": round(gap, 3),
            "same_runtime_and_session": True, "lease_seconds": 60}


async def slow_revoke(root, cleanup):
    a, b, sid = await pair(root, cleanup)
    run = a.app._messaging._run
    selector = {"path": "/users/" + b.username + "/devices"}
    await control(op="http", **selector, status=200, count=1, delay=5)
    preparing = asyncio.create_task(a.app.prepare_peer(b.username, b.context.device_id))
    await status_until(selector, lambda result: result["active"] == 1, timeout=10)
    view = (await a.app.peer_revocation_view(b.context.scope.account_id, b.context.device_id, origin=a.context)).value
    revoked = await a.app.revoke_peer_trust(view.ticket, confirmed=True, origin=a.context)
    result = (await asyncio.gather(preparing, return_exceptions=True))[0]
    assert revoked.value.accepted and revoked.value.trust
    assert isinstance(result, (ApplicationContractError, HandshakeError))
    assert a.app._messaging._run is run and sid not in run.handshake._sessions
    assert (b.context.scope.account_id, b.context.device_id) not in run.handshake._renewals
    assert not a.app._revocation_policy.allowed(a.context, b.context.scope.account_id, b.context.device_id)
    return {"real_slow_directory_seconds": 5, "late_reply_rejected_after_local_revocation": True}


async def refresh_failure(root, cleanup):
    a, b, sid = await pair(root, cleanup)
    old = a.app._messaging._run
    header_hash = sha256(("Bearer " + a.token()).encode()).hexdigest()
    await control(op="http", path="/login/refresh", authorization_sha256=header_hash, status=503, count=-1)
    await until(lambda: 503 in a.probe.refresh_codes, timeout=45)
    assert a.app._auth.current_session is not None and a.app._messaging._run is old
    await until(lambda: a.app._auth.state is AuthState.REAUTH_REQUIRED, timeout=85)
    assert not old.alive and a.probe.real_logins == 1 and 200 not in a.probe.refresh_codes
    assert b.app._messaging.view.status is LifecycleStatus.CONNECTED
    await a.app.login(URL, a.username, a.password)
    await a.app.unlock_device_keys(a.secret)
    rebound = (await a.app.initialize_device()).context
    assert rebound.device_id == a.context.device_id
    a.context = rebound
    await connect(a)
    fresh = await establish(a.peer_tuple(), b.peer_tuple())
    assert fresh != sid
    await delivered(a, b, fresh)
    return {"real_tls_refresh_503": True, "authoritative_expiry_requires_login": True,
            "no_automatic_password_submission": True, "explicit_original_device_reauthentication": True}


CASES = ["transport-rst", "transport-flapping", "upgrade-429", "stop-upgrade-wait", "application-rst",
         "late-echo", "late-echo-revoked", "default-pacing", "directory-503", "directory-429",
         "directory-expiry", "slow-directory-revoked", "refresh-503-expiry"]


async def exercise(case, root):
    await control(op="reset")
    errors = []
    loop = asyncio.get_running_loop()
    old_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, _context: errors.append(True))
    try:
        async with AsyncExitStack() as cleanup:
            if case in ("transport-rst", "transport-flapping", "upgrade-429", "stop-upgrade-wait"):
                result = await bare_transport(root, cleanup, flap=case == "transport-flapping",
                    rate=case == "upgrade-429", cancel=case == "stop-upgrade-wait")
            elif case == "application-rst":
                result = await application_abort(root, cleanup)
            elif case.startswith("late-echo"):
                result = await late_echo(root, cleanup, revoke=case == "late-echo-revoked")
            elif case == "default-pacing":
                result = await pacing(root, cleanup)
            elif case.startswith("directory-"):
                result = await directory_fault(root, cleanup, rate=case == "directory-429", expire=case == "directory-expiry")
            elif case == "slow-directory-revoked":
                result = await slow_revoke(root, cleanup)
            else:
                result = await refresh_failure(root, cleanup)
        await asyncio.sleep(0)
        assert not errors, "Unhandled background operation"
        return result
    finally:
        loop.set_exception_handler(old_handler)


@pytest.mark.parametrize("case", CASES)
def test_real_tls_network_faults(case):
    assert os.environ.get("M2_NETWORK_TLS_FIXTURE") == "1", "Use only the disposable M2 network TLS fixture"
    assert os.environ.get("SSL_CERT_FILE") == "/cert/relay.pem"
    with TemporaryDirectory(prefix="m252c-network-") as folder:
        result = asyncio.run(asyncio.wait_for(exercise(case, Path(folder)), timeout=180))
    print(json.dumps({"case": case, **result}, sort_keys=True), flush=True)
