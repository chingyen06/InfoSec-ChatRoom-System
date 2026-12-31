"""Opt-in real TLS login-expiry boundaries; Server and Provider code stay unchanged."""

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
from uuid import uuid4

import pytest

from client.application.auth import AuthenticationRequired, AuthState, StaleOperationError
from client.application.formal import formal_application
from client.application.lifecycle import LifecycleStatus
from client.config import ClientSettings
from client.transport.http_client import HttpClient, HttpResponseError
from client.transport.websocket_backend import WebSocketFailure, connect_websocket
from tests.member2_backend.renewal_flow import URL, WS, SERVER, establish, exchange


@dataclass(repr=False)
class Probe:
    password_logins: int = 0
    refresh_codes: list = field(default_factory=list)
    refresh_lifetimes: list = field(default_factory=list)
    rejected_codes: list = field(default_factory=list)
    login_lifetimes: list = field(default_factory=list)
    sockets: list = field(default_factory=list)
    authenticated: int = 0
    close_codes: list = field(default_factory=list)

    def client(self, settings):
        probe = self

        class ObservedHttp(HttpClient):
            async def request(self, method, path, **kwargs):
                refresh = method == "POST" and path == "/login/refresh"
                login = method == "POST" and path == "/login"
                if login:
                    probe.password_logins += 1
                try:
                    result = await super().request(method, path, **kwargs)
                except HttpResponseError as error:
                    probe.rejected_codes.append(error.status_code)
                    if refresh:
                        probe.refresh_codes.append(error.status_code)
                    raise
                if refresh:
                    probe.refresh_codes.append(200)
                    probe.refresh_lifetimes.append(result["expires_in"])
                elif login:
                    probe.login_lifetimes.append(result["expires_in"])
                return result

        return ObservedHttp(settings)

    async def connector(self, url, **options):
        probe = self
        inner = await connect_websocket(url, **options)

        class ObservedSocket:
            async def recv(self):
                try:
                    raw = await inner.recv()
                except WebSocketFailure as error:
                    if error.close_code is not None:
                        probe.close_codes.append(error.close_code)
                    raise
                if json.loads(raw).get("type") == "auth_ok":
                    probe.authenticated += 1
                return raw

            async def send(self, raw):
                return await inner.send(raw)

            async def close(self):
                return await inner.close()

        socket = ObservedSocket()
        self.sockets.append(socket)
        return socket


@dataclass(repr=False)
class Local:
    app: object
    username: str
    password: str
    secret: bytes
    context: object
    pins: object
    probe: Probe

    def peer_tuple(self):
        return self.app, self.username, self.context.scope.account_id, self.context


async def until(predicate, timeout=90):
    async def wait():
        while not predicate():
            await asyncio.sleep(.025)
    await asyncio.wait_for(wait(), timeout)


async def enroll(root, cleanup):
    probe = Probe()
    app = formal_application(ClientSettings(URL, WS, root), server_id=SERVER, client_factory=probe.client)
    cleanup.push_async_callback(app.close)
    username, password, secret = "b" + uuid4().hex[:12], secrets.token_hex(16), secrets.token_bytes(32)
    await app.register(URL, username, password)
    await app.login(URL, username, password)
    await app.create_device_keys("renewal-boundary", secret)
    context = (await app.initialize_device()).context
    pins = (await app.initialize_trust(origin=context)).value.local_fingerprints
    assert 0 < probe.login_lifetimes[0] <= 60
    return Local(app, username, password, secret, context, pins, probe)


async def connect(local):
    # Only observe the real socket boundary; authentication and providers stay real.
    with patch("client.device.integration.connect_websocket", local.probe.connector):
        assert (await local.app.start_messaging()).status is LifecycleStatus.CONNECTED


def assert_expired(local):
    assert local.app._auth.state is AuthState.REAUTH_REQUIRED
    assert local.app._auth.current_session is None
    assert local.app._messaging.view.status is LifecycleStatus.REAUTH_REQUIRED
    assert not local.app._messaging.session_snapshots()
    assert local.probe.password_logins == 1, "Client automatically resubmitted a password"


async def explicit_relogin(local):
    # A simulated user explicitly enters credentials and unlocks the ORIGINAL device.
    login = await local.app.login(URL, local.username, local.password)
    assert login.context.login_id != local.context.login_id
    await local.app.unlock_device_keys(local.secret)
    rebound = (await local.app.initialize_device()).context
    assert rebound.device_id == local.context.device_id
    assert rebound.scope == local.context.scope
    previous_sockets = len(local.probe.sockets)
    await connect(local)
    assert len(local.probe.sockets) == previous_sockets + 1
    assert local.probe.authenticated == previous_sockets + 1
    assert local.probe.password_logins == 2


async def no_renewal(root):
    async with AsyncExitStack() as cleanup:
        local = await enroll(root, cleanup)
        await connect(local)
        retired = local.app._messaging._run
        started = time.monotonic()
        # With no peer checks or UI polling, deliberately leave this login unrenewed.
        await until(lambda: local.app._auth.state is AuthState.REAUTH_REQUIRED)
        assert_expired(local)
        assert not retired.alive
        assert 4401 in local.probe.close_codes
        assert local.probe.refresh_codes == []
        assert local.probe.authenticated == 1
        with pytest.raises(AuthenticationRequired):
            await local.app.start_messaging()
        assert len(local.probe.sockets) == 1
        elapsed = time.monotonic() - started
        await explicit_relogin(local)
        return {"case": "no-renewal", "elapsed_seconds": round(elapsed, 2), "close_4401": True,
                "refresh_requests": 0, "no_automatic_password_retry": True, "original_device_reauthenticated": True}


async def refresh_denied(root):
    async with AsyncExitStack() as cleanup:
        local = await enroll(root, cleanup)
        await connect(local)
        await local.app.stop_messaging()
        # A normal UI poll schedules refresh at its real deadline. No direct _refresh call.
        await asyncio.sleep(max(0, local.app._auth._refresh_at - time.monotonic()) + .2)
        await local.app.chat_updates()
        await until(lambda: 403 in local.probe.refresh_codes, timeout=10)
        assert local.app._auth.state is AuthState.SIGNED_IN
        assert local.app._auth.current_session is not None
        assert local.probe.password_logins == 1
        deadline = local.app._auth._expires_at
        await asyncio.sleep(max(0, deadline - time.monotonic()) + 2)
        try:
            await local.app.own_devices()
        except (AuthenticationRequired, StaleOperationError):
            pass
        else:
            raise AssertionError("Expired login still authorized a real REST request")
        assert 401 in local.probe.rejected_codes
        assert_expired(local)
        await explicit_relogin(local)
        return {"case": "refresh-denied", "real_refresh_http_403": True, "valid_login_retained_before_expiry": True,
                "real_expired_rest_http_401": True, "no_automatic_password_retry": True,
                "original_device_reauthenticated": True}


async def max_lifetime(root):
    assert os.environ["M2_RENEWAL_LOGIN_MAX_MINUTES"] == "1"
    async with AsyncExitStack() as cleanup:
        a = await enroll(root / "alice", cleanup)
        b = await enroll(root / "bob", cleanup)
        for local, remote in ((a, b), (b, a)):
            inspected = (await local.app.inspect_device_trust(remote.username, remote.context.device_id,
                                                             origin=local.context)).value
            approved = await local.app.approve_device_trust(inspected.ticket, remote.pins,
                                                            confirmed=True, origin=local.context)
            assert approved.value.row.state == "trusted"
            await connect(local)
        sid = await establish(a.peer_tuple(), b.peer_tuple())
        await exchange(a.peer_tuple(), b.peer_tuple(), sid)
        runs = [local.app._messaging._run for local in (a, b)]
        await until(lambda: all(200 in local.probe.refresh_codes for local in (a, b)), timeout=45)
        for local in (a, b):
            assert all(0 < lifetime < local.probe.login_lifetimes[0] for lifetime in local.probe.refresh_lifetimes)
        # Keep the peer renewal tasks running; the Server's total login limit still wins.
        await until(lambda: all(local.app._auth.state is AuthState.REAUTH_REQUIRED for local in (a, b)))
        for local, retired in zip((a, b), runs):
            assert_expired(local)
            assert not retired.alive
            assert 4401 in local.probe.close_codes
            assert local.probe.authenticated == 1
            assert len(local.probe.sockets) == 1
        lifetimes = [list(local.probe.refresh_lifetimes) for local in (a, b)]
        await explicit_relogin(a)
        return {"case": "max-lifetime", "fixture_login_max_minutes": 1, "refresh_lifetimes": lifetimes,
                "successful_refresh_did_not_bypass_total_limit": True, "both_close_4401": True,
                "sessions_retired": True, "original_device_reauthenticated": True}


CASES = {"no-renewal": no_renewal, "refresh-denied": refresh_denied, "max-lifetime": max_lifetime}


@pytest.mark.parametrize("case", [os.environ.get("M2_RENEWAL_CASE", "missing-fixture")])
def test_real_tls_renewal_boundary(case):
    assert os.environ.get("M2_RENEWAL_BOUNDARY_FIXTURE") == "1", "Use only the disposable boundary Compose overlay"
    assert os.environ.get("SSL_CERT_FILE") == "/cert/relay.pem"
    assert case in CASES
    expected_cap = "1" if case == "max-lifetime" else "720"
    assert os.environ.get("M2_RENEWAL_LOGIN_MAX_MINUTES") == expected_cap
    with TemporaryDirectory(prefix="m2-renewal-boundary-") as folder:
        result = asyncio.run(asyncio.wait_for(CASES[case](Path(folder)), timeout=150))
    print(json.dumps(result, sort_keys=True), flush=True)
