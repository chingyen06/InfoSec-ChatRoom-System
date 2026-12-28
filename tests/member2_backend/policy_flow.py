"""M2 policy acceptance against real providers and a disposable real Backend.

Only test quota reservations and login expiry rows are arranged. Production
clocks, cryptographic providers, rate settings and authentication rules stay real.
"""

import asyncio
import os
import socket
from contextlib import AsyncExitStack
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import uvicorn
from sqlalchemy import update

from client.application.auth import AuthService, AuthState
from client.application.lifecycle import LifecycleStatus
from client.config import ClientSettings
from client.storage.outbox import OutboxRepository, OutboxState
from client.transport.http_client import HttpClient, HttpResponseError
from tests.member2_backend.formal_matrix import credentials, device, pair, connect, session, exchange


def run_policy_backend(root, exercise):
    directory = os.environ.get('P33_TEST_DATA_DIR')
    if (os.environ.get('RUN_FORMAL_BACKEND_INTEGRATION') != '1'
            or os.environ.get('POSTGRES_HOST') != '127.0.0.1' or not directory):
        pytest.fail('Use the disposable formal Backend stack')
    from app.config import settings
    from app.database import database
    from app.main import app
    with database.engine.connect() as connection:
        if not Path(directory).samefile(connection.exec_driver_sql('SHOW data_directory').scalar_one()):
            pytest.fail('Unexpected PostgreSQL cluster')

    async def scenario():
        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            endpoint = f'http://127.0.0.1:{listener.getsockname()[1]}'
            server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level='error'))
            task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(120):
                    while not server.started:
                        if task.done():
                            await task
                            pytest.fail('Server did not start')
                        await asyncio.sleep(.01)
                    await exercise(endpoint, settings.server_id, root)
            finally:
                server.should_exit = True
                await task
    asyncio.run(scenario())


async def until(predicate, timeout=15):
    async def wait():
        while not predicate():
            await asyncio.sleep(.01)
    await asyncio.wait_for(wait(), timeout)


def expiry(local, seconds):
    from app.auth import token_service
    from app.database import database
    from app.models import LoginSession
    token = local[0]._auth.current_session.context.access_token
    deadline = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    with database.engine.begin() as connection:
        connection.execute(update(LoginSession).where(
            LoginSession.id == token_service.decode(token).session_id).values(expires_at=deadline))
    return deadline


async def clients(url, server_id, root, cleanup):
    ca, cb = credentials(), credentials()
    a = await device(url, server_id, root / 'alice', cleanup, ca, register=True)
    b = await device(url, server_id, root / 'bob', cleanup, cb, register=True)
    await pair(a, b)
    return a, b, ca


async def rate_limited_login(url, server_id, root):
    class CountedHttp(HttpClient):
        def __init__(self, settings):
            super().__init__(settings)
            self.posts = 0
        async def request(self, method, path, **kwargs):
            if method == 'POST' and path in ('/login', '/register'):
                self.posts += 1
            return await super().request(method, path, **kwargs)

    config = ClientSettings.from_env({}, rest_url=url, data_dir=str(root))
    http = CountedHttp(config)
    auth = AuthService(config, client_factory=lambda _: http)
    username, password = credentials()
    try:
        await auth.register(username, password)
        for _ in range(10):
            with pytest.raises(HttpResponseError) as failure:
                await auth.login(username, 'intentionally-wrong-password')
            assert failure.value.status_code == 401
        with pytest.raises(HttpResponseError) as limited:
            await auth.login(username, password)
        assert limited.value.status_code == 429 and 1 <= limited.value.retry_after <= 60
        posts = http.posts
        auth.set_server(config)  # BrowserApplication reselects the endpoint on login.
        for operation in (auth.login, auth.register):
            with pytest.raises(HttpResponseError) as blocked:
                await operation(username, password)
            assert blocked.value.status_code == 429 and blocked.value.retry_after > 0
        assert http.posts == posts and auth.state is AuthState.SIGNED_OUT
    finally:
        auth.logout()


async def paced_delivery(url, server_id, root):
    from app.api.messages import frame_pacer
    from app.config import settings
    async with AsyncExitStack() as cleanup:
        a, b, _ = await clients(url, server_id, root, cleanup)
        await connect(a, b)
        sid = await session(a, b)
        runtime = a[0]._messaging.view.runtime_id
        assert settings.ws_frames_per_second == 20 and settings.ws_frame_burst == 200
        # Arrange queued work through the real pacer's public quota interface;
        # no dummy packets, replacement algorithm, time shift or rate override.
        quota = UUID(a[2]), UUID(a[3].device_id)
        delays = [frame_pacer.reserve(quota) for _ in range(240)]
        assert delays[-1] > 1
        a[0]._messaging._run.outbox._timeout = .05
        identifier = str(uuid4())
        await a[0].chat_send(local_id=identifier, session_id=sid, peer_user_id=b[2],
                            peer_device_id=b[3].device_id, text='paced ciphertext survives delayed echo')
        repository = OutboxRepository(a[0]._database, a[3].scope, a[0]._device_integrations.key_access.root)
        original = repository.get(identifier, a[3].device_id)
        await until(lambda: repository.get(identifier, a[3].device_id).state is OutboxState.UNKNOWN)
        assert a[0]._messaging.view.status is LifecycleStatus.CONNECTED
        await until(lambda: repository.get(identifier, a[3].device_id).state is OutboxState.STORED)
        stored = repository.get(identifier, a[3].device_id)
        assert (stored.frame_json, stored.sequence, stored.attempt_count) == (original.frame_json, original.sequence, 1)
        assert a[0]._messaging.view.runtime_id == runtime
        assert a[0]._revocation_policy.allowed(a[3], b[2], b[3].device_id)
        info = await a[0]._messaging._run.handshake._bridge.get_session_info(sid)
        assert info.sent_count == 1
        await exchange(b, a, sid)


async def expired_login(url, server_id, root):
    async with AsyncExitStack() as cleanup:
        a, b, ca = await clients(url, server_id, root, cleanup)
        old_context = a[3]
        expiry(a, 8)  # Real DB expiry is arranged before Watcher starts waiting.
        await connect(a)
        old_runtime = a[0]._messaging.view.runtime_id
        await until(lambda: a[0]._auth.state is AuthState.REAUTH_REQUIRED, timeout=15)
        assert a[0]._messaging.view.status is LifecycleStatus.REAUTH_REQUIRED
        assert a[0]._auth.current_session is None
        await a[0]._device_integrations.drain()
        assert a[0]._device_integrations._bundle is None
        await a[0].login(url, *ca)
        await a[0].unlock_device_keys(a[4])
        context = (await a[0].initialize_device()).context
        assert context.device_id == old_context.device_id and context.login_id != old_context.login_id
        a = a[0], a[1], a[2], context, a[4]
        await connect(a, b)
        sid = await session(a, b)
        assert a[0]._messaging.view.runtime_id != old_runtime
        await exchange(a, b, sid)
        await exchange(b, a, sid)


async def extended_login(url, server_id, root):
    async with AsyncExitStack() as cleanup:
        a, b, _ = await clients(url, server_id, root, cleanup)
        original_deadline = expiry(a, 20)
        await connect(a, b)
        sid = await session(a, b)
        runtime, bundle = a[0]._messaging.view.runtime_id, a[0]._device_integrations._bundle
        origin = a[0]._auth.current_session.context
        # Invoke the production bearer-only refresh function, without changing
        # Client clocks, password retries, Provider leases or Server rules.
        await a[0]._auth._refresh(origin, a[0]._auth._client)
        assert a[0]._auth.current_session.context.stamp == origin.stamp
        delay = max(0, (original_deadline - datetime.now(timezone.utc)).total_seconds())
        await asyncio.sleep(delay + .3)
        assert a[0]._messaging.view.status is LifecycleStatus.CONNECTED
        assert a[0]._messaging.view.runtime_id == runtime and a[0]._device_integrations._bundle is bundle
        await exchange(a, b, sid)
        await exchange(b, a, sid)


def test_real_login_429_retry_after_prevents_early_password_posts(tmp_path):
    run_policy_backend(tmp_path, rate_limited_login)


def test_real_default_frame_pacing_keeps_unknown_ciphertext_until_exact_echo(tmp_path):
    run_policy_backend(tmp_path, paced_delivery)


def test_real_4401_requires_reauthentication_and_fresh_session(tmp_path):
    run_policy_backend(tmp_path, expired_login)


def test_real_refresh_preserves_same_runtime_and_session_across_old_expiry(tmp_path):
    run_policy_backend(tmp_path, extended_login)
