"""P2 connection ownership with the genuine P3 authentication implementation."""

import asyncio
import json
import os
import time
from contextlib import asynccontextmanager
from dataclasses import replace
from uuid import uuid4

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from client.application.context import LoginContext
from client.application.events import ConnectionChanged, ConnectionState, FailureCode, OperationFailed
from client.application.formal import formal_application
from client.application.lifecycle import LifecycleStatus
from client.config import ClientSettings, ConfigurationError
from client.device.secure import DeviceChallenge
from client.integrations.device_runtime import DEVICE_SETUP_TIMEOUT
from client.transport.websocket_backend import WebSocketFailure, closed_failure
from client.transport.websocket_client import WebSocketTransport
from tests.client.device_key_fixtures import DeviceRest, SECRET
from tests.client.test_auth import DelayedResponse, settings
from tests.client.test_messages import ALICE
from tests.client.test_schema_v2 import DEVICE, SERVER
from tests.client.test_websocket_client import Connector, FakeSocket, Sink


@asynccontextmanager
async def ready_app(directory):
    config = ClientSettings.from_env({}, rest_url=SERVER, data_dir=str(directory))
    app = formal_application(config, server_id="configured-server", client_factory=lambda _: DeviceRest())
    try:
        await app.login(SERVER, "alice", "login-password")
        await app.create_device_keys("Alice", SECRET)
        initialized = await app.initialize_device()
        await app._device_integrations.prepare(initialized.context)
        yield app, config, app._auth.current_session.context
    finally:
        await app.close()


class AuthSocket(FakeSocket):
    def __init__(self, context, *, server_id="configured-server"):
        super().__init__()
        now = int(time.time())
        challenge = DeviceChallenge(context.scope, context.device_id, str(uuid4()), os.urandom(32),
                                    now, now + 60, server_id, str(uuid4()))
        self.connection_id = challenge.connection_id
        self.context = context
        self.read_started = asyncio.Event()
        self.incoming.put_nowait(json.dumps({"v": 1, "type": "auth_challenge", "data": json.loads(challenge.encode())}))

    async def recv(self):
        self.read_started.set()
        return await super().recv()

    def accept(self):
        self.incoming.put_nowait(json.dumps({"v": 1, "type": "auth_ok", "data": {
            "device_id": self.context.device_id, "connection_id": self.connection_id}}))


def states(sink):
    return [event.state for event in sink.events if isinstance(event, ConnectionChanged)]


def config_scope():
    from client.domain.context import AccountScope
    return AccountScope(SERVER, ALICE)


class DeviceTransportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="m227-transport-")
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def patch_dependency(self, *args):
        replacement = patch(*args) if len(args) == 2 else patch.object(*args)
        replacement.start()
        self.addCleanup(replacement.stop)

    def test_explicit_cancel_closes_authentication_and_propagates_cancellation(self):
        async def scenario():
            async with ready_app(self.directory) as (app, config, context):
                socket, sink = AuthSocket(context), Sink()
                socket.incoming.get_nowait()
                self.patch_dependency("client.device.integration.connect_websocket", Connector(socket))
                transport = app._device_integrations.transport_factory(config, event_sink=sink)
                pending = asyncio.create_task(transport.connect(context))
                try:
                    await asyncio.wait_for(socket.read_started.wait(), 10)
                    pending.cancel()
                    with self.assertRaises(asyncio.CancelledError):
                        await pending
                    assert socket.closed.is_set() and not socket.sent
                    assert ConnectionState.CONNECTED not in states(sink)
                    assert not any(isinstance(event, OperationFailed) for event in sink.events)
                finally:
                    await transport.close()

        asyncio.run(scenario())

    def test_formal_transport_waits_for_auth_ok_and_keeps_raw_open_limit(self):
        tmp_path = self.directory
        async def scenario():
            async with ready_app(tmp_path) as (app, config, context):
                socket, sink = AuthSocket(context), Sink()
                connector = Connector(socket)
                self.patch_dependency("client.device.integration.connect_websocket", connector)
                original = WebSocketTransport.__init__

                def small_network_limit(self, *args, **kwargs):
                    original(self, *args, **dict(kwargs, open_timeout=.01))

                self.patch_dependency(WebSocketTransport, "__init__", small_network_limit)
                transport = app._device_integrations.transport_factory(config, event_sink=sink)
                pending = asyncio.create_task(transport.connect(context))
                try:
                    await asyncio.wait_for(socket.send_started.wait(), 10)
                    await asyncio.sleep(.03)
                    assert not pending.done()
                    assert states(sink) == [ConnectionState.CONNECTING]
                    assert connector.calls[0][1]["open_timeout"] == .01
                    assert transport._settings.device_setup_timeout == DEVICE_SETUP_TIMEOUT
                    with self.assertRaisesRegex(WebSocketFailure, "not connected"):
                        await transport.send_frame("chat-must-not-leave")
                    assert [json.loads(frame)["type"] for frame in socket.sent] == ["auth_proof"]
                    socket.accept()
                    await asyncio.wait_for(pending, 10)
                    assert states(sink)[-1] is ConnectionState.CONNECTED
                    socket.incoming.put_nowait("ordinary-frame")
                    assert (await transport.receive_frame()).raw_frame == "ordinary-frame"
                    assert socket.max_readers == 1
                finally:
                    await transport.close()
                    await asyncio.gather(pending, return_exceptions=True)
                assert socket.closed.is_set()

        asyncio.run(scenario())

    def test_each_automatic_reconnect_authenticates_new_socket_once(self):
        tmp_path = self.directory
        async def scenario():
            async with ready_app(tmp_path) as (app, config, context):
                first, second, sink = AuthSocket(context), AuthSocket(context), Sink()
                connector = Connector(first, second)
                self.patch_dependency("client.device.integration.connect_websocket", connector)
                transport = app._device_integrations.transport_factory(config, event_sink=sink)
                try:
                    first.accept()
                    await transport.connect(context)
                    first.incoming.put_nowait(closed_failure(1006))
                    await asyncio.wait_for(second.send_started.wait(), 10)
                    assert states(sink).count(ConnectionState.CONNECTED) == 1
                    with self.assertRaises(WebSocketFailure):
                        await transport.send_frame("never-replay")
                    second.accept()
                    second.incoming.put_nowait("after-fresh-authentication")
                    assert (await asyncio.wait_for(transport.receive_frame(), 10)).raw_frame == "after-fresh-authentication"
                    assert states(sink).count(ConnectionState.CONNECTED) == 2
                    assert first.connection_id != second.connection_id
                    for socket in (first, second):
                        assert [json.loads(frame)["type"] for frame in socket.sent] == ["auth_proof"]
                        assert socket.max_readers == 1
                    assert first.closed.is_set()
                finally:
                    await transport.close()

        asyncio.run(scenario())

    def _check_authentication_failure_closes_without_retry_or_fallback(self, case, kind, code):
        tmp_path = self.directory
        async def scenario():
            async with ready_app(tmp_path) as (app, config, context):
                socket = AuthSocket(context, server_id="foreign-server" if case == "server" else "configured-server")
                if case != "server":
                    socket.incoming.get_nowait()
                    socket.incoming.put_nowait({
                        "rejected": json.dumps({"v": 1, "type": "error", "code": "auth_failed", "detail": "untrusted"}),
                        "timeout": TimeoutError(), "token": closed_failure(4401), "device": closed_failure(4403),
                    }[case])
                sink, connector = Sink(), Connector(socket)
                self.patch_dependency("client.device.integration.connect_websocket", connector)
                transport = app._device_integrations.transport_factory(config, event_sink=sink)
                try:
                    with self.assertRaises(WebSocketFailure) as caught:
                        await transport.connect(context)
                    assert caught.exception.kind == kind
                    assert "untrusted" not in str(caught.exception)
                    assert socket.closed.is_set() and not socket.sent
                    assert len(connector.calls) == 1
                    assert ConnectionState.CONNECTED not in states(sink)
                    assert [event.code for event in sink.events if isinstance(event, OperationFailed)] == [code]
                    with self.assertRaises(WebSocketFailure):
                        await transport.send_frame("forbidden")
                    # A transport rejection is not permission to persistently revoke.
                    keys = app._device_integrations._bundle.integration.identity_provider
                    assert await keys.load_identity(context.scope) is not None
                finally:
                    await transport.close()

        asyncio.run(scenario())

    def test_authentication_failure_closes_without_retry_or_fallback_0(self):
        # P3 deliberately reports a challenge binding mismatch as unavailable.
        self._check_authentication_failure_closes_without_retry_or_fallback('server', 'device_unavailable', FailureCode.IDENTITY_UNAVAILABLE)

    def test_authentication_failure_closes_without_retry_or_fallback_1(self):
        self._check_authentication_failure_closes_without_retry_or_fallback('rejected', 'device_authentication_failed', FailureCode.DEVICE_AUTHENTICATION_FAILED)

    def test_authentication_failure_closes_without_retry_or_fallback_2(self):
        self._check_authentication_failure_closes_without_retry_or_fallback('timeout', 'device_authentication_timeout', FailureCode.DEVICE_AUTHENTICATION_TIMEOUT)

    def test_authentication_failure_closes_without_retry_or_fallback_3(self):
        self._check_authentication_failure_closes_without_retry_or_fallback('token', 'authentication_required', FailureCode.AUTHENTICATION_REQUIRED)

    def test_authentication_failure_closes_without_retry_or_fallback_4(self):
        self._check_authentication_failure_closes_without_retry_or_fallback('device', 'device_unavailable', FailureCode.IDENTITY_UNAVAILABLE)

    def test_cancel_during_login_switch_closes_old_authentication_socket(self):
        tmp_path = self.directory
        async def scenario():
            async with ready_app(tmp_path) as (app, config, context):
                socket = AuthSocket(context)
                socket.incoming.get_nowait()  # Authentication is waiting for its challenge.
                self.patch_dependency("client.device.integration.connect_websocket", Connector(socket))
                pending = asyncio.create_task(app.start_messaging())
                await asyncio.wait_for(socket.read_started.wait(), 10)
                await app.login(SERVER, "bob", "other-password")
                await asyncio.gather(pending, return_exceptions=True)
                assert socket.closed.is_set() and not socket.sent
                assert app._auth.current_session.context.scope != context.scope
                assert app._device_integrations._bundle is None
                assert not app._device_integrations.key_access.is_unlocked(context)
                assert (await app.messaging_view()).status is not LifecycleStatus.CONNECTED

        asyncio.run(scenario())

    def _check_formal_lifecycle_preserves_authentication_failure_state(self, kind, status):
        tmp_path = self.directory
        async def scenario():
            async with ready_app(tmp_path) as (app, config, context):
                socket = AuthSocket(context)
                socket.incoming.get_nowait()
                socket.incoming.put_nowait(TimeoutError() if kind == "timeout" else "invalid-auth-frame")
                self.patch_dependency("client.device.integration.connect_websocket", Connector(socket))
                view = await app.start_messaging()
                assert view.status is status and view.runtime_id is None
                assert socket.closed.is_set()
                assert app._device_integrations._bundle is None

        asyncio.run(scenario())

    def test_formal_lifecycle_preserves_authentication_failure_state_0(self):
        self._check_formal_lifecycle_preserves_authentication_failure_state('protocol', LifecycleStatus.DEVICE_AUTHENTICATION_FAILED)

    def test_formal_lifecycle_preserves_authentication_failure_state_1(self):
        self._check_formal_lifecycle_preserves_authentication_failure_state('timeout', LifecycleStatus.DEVICE_AUTHENTICATION_TIMEOUT)

    def test_required_profile_separates_network_retry_from_setup_deadline(self):
        async def scenario():
            config = replace(settings(), device_setup_timeout=.05)
            context = LoginContext(config_scope(), "token", device_id=DEVICE)
            socket = FakeSocket()
            connector = Connector(WebSocketFailure("timeout", retryable=True), socket)
            transport = WebSocketTransport(config, connector=connector, retry_delays=(.001,))
            try:
                await transport.connect(context)
                assert len(connector.calls) == 2
            finally:
                await transport.close()
            cancelled = asyncio.Event()

            async def stalled(url, **options):
                try:
                    await asyncio.Future()
                finally:
                    cancelled.set()

            transport = WebSocketTransport(config, connector=stalled, retry_delays=(.001,))
            try:
                with self.assertRaises(WebSocketFailure) as caught:
                    await transport.connect(context)
                assert caught.exception.kind == "device_authentication_timeout"
                assert cancelled.is_set()
            finally:
                await transport.close()

        asyncio.run(scenario())

    def test_required_profile_blocks_replacement_until_cancel_resistant_setup_exits(self):
        async def scenario():
            config = replace(settings(), device_setup_timeout=85)
            context = LoginContext(config_scope(), "old-token", device_id=DEVICE)
            delayed, old_socket, next_socket, calls = DelayedResponse(), FakeSocket(), FakeSocket(), []

            async def connector(url, **options):
                calls.append(url)
                return await delayed.wait(old_socket) if len(calls) == 1 else next_socket

            transport = WebSocketTransport(config, connector=connector, close_timeout=.01)
            pending = asyncio.create_task(transport.connect(context))
            try:
                await asyncio.wait_for(delayed.started.wait(), 5)
                with self.assertRaises(WebSocketFailure) as caught:
                    await transport.close()
                assert caught.exception.kind == "close_pending"
                with self.assertRaises(WebSocketFailure):
                    await pending
                with self.assertRaises(WebSocketFailure) as caught:
                    await transport.connect(context)
                assert caught.exception.kind == "close_pending" and len(calls) == 1
                delayed.release.set()
                await asyncio.wait_for(old_socket.closed.wait(), 5)
                await transport.close()
                await transport.connect(context)
                assert len(calls) == 2
            finally:
                delayed.release.set()
                await transport.close()
                await asyncio.gather(pending, return_exceptions=True)

        asyncio.run(scenario())

    def _check_invalid_device_setup_budget_is_rejected(self, limit):
        with self.assertRaises(ConfigurationError):
            replace(settings(), device_setup_timeout=limit)

    def test_invalid_device_setup_budget_is_rejected_0(self):
        self._check_invalid_device_setup_budget_is_rejected(True)

    def test_invalid_device_setup_budget_is_rejected_1(self):
        self._check_invalid_device_setup_budget_is_rejected(0)

    def test_invalid_device_setup_budget_is_rejected_2(self):
        self._check_invalid_device_setup_budget_is_rejected(-1)

    def test_invalid_device_setup_budget_is_rejected_3(self):
        self._check_invalid_device_setup_budget_is_rejected(float("nan"))

    def test_invalid_device_setup_budget_is_rejected_4(self):
        self._check_invalid_device_setup_budget_is_rejected(float("inf"))

    def test_invalid_device_setup_budget_is_rejected_5(self):
        self._check_invalid_device_setup_budget_is_rejected(301)

    def test_invalid_device_setup_budget_is_rejected_6(self):
        self._check_invalid_device_setup_budget_is_rejected("85")

    def test_invalid_device_setup_budget_is_rejected_7(self):
        self._check_invalid_device_setup_budget_is_rejected(10 ** 400)
