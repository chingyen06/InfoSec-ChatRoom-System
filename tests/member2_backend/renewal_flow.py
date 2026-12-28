"""Opt-in M2 renewal acceptance using compose.member2.renewal-test.yml.

Only disposable accounts and the isolated recovery TLS fixture are supported.
Neither production clocks/TTLs nor renewal providers are replaced by this test.
"""

import asyncio
import json
import os
import secrets
import time
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import quote
from uuid import uuid4

from client.application.context import ApplicationContractError
from client.application.formal import formal_application
from client.application.lifecycle import LifecycleStatus
from client.application.messaging_events import PlaintextReceived
from client.config import ClientSettings
from client.transport.http_client import HttpClient, HttpResponseError


URL, WS, SERVER = "https://relay:8443", "wss://relay:8443/ws", "recovery-gate"
IDLE_SECONDS = 185


@dataclass(repr=False)
class Probe:
    refreshes: int = 0
    directory_reads: int = 0
    injected_failures: int = 0
    fail_next_directory: bool = False
    lifetimes: list = field(default_factory=list)

    def client(self, settings):
        probe = self

        class ObservedHttp(HttpClient):
            async def request(self, method, path, **kwargs):
                directory = method == "GET" and path.startswith("/users/") and path.endswith("/devices")
                if directory and probe.fail_next_directory:
                    probe.fail_next_directory = False
                    probe.injected_failures += 1
                    raise HttpResponseError(503, None, ())
                result = await super().request(method, path, **kwargs)
                if method == "POST" and path in ("/login", "/login/refresh"):
                    probe.lifetimes.append(result.get("expires_in"))
                    if path == "/login/refresh":
                        probe.refreshes += 1
                if directory:
                    probe.directory_reads += 1
                return result

        return ObservedHttp(settings)


async def establish(a, b):
    await b[0].prepare_peer(a[1], a[3].device_id)
    sid = (await a[0].start_handshake(b[1], b[3].device_id)).session.session_id

    async def active(local):
        while not any(item.session_id == sid and item.state == "active"
                      for item in (await local[0].chat_updates()).value.sessions):
            await asyncio.sleep(.02)

    await asyncio.wait_for(asyncio.gather(active(a), active(b)), 15)
    return sid


async def exchange(a, b, sid):
    for sender, receiver in ((a, b), (b, a)):
        text = "renewal acceptance \u4f60\u597d " + uuid4().hex
        await sender[0].chat_send(local_id=str(uuid4()), session_id=sid, peer_user_id=receiver[2],
                                  peer_device_id=receiver[3].device_id, text=text)

        async def received():
            while True:
                events = (await receiver[0].messaging_events()).events
                if any(isinstance(event, PlaintextReceived) and event.header.session_id == sid
                       and event.plaintext == text.encode("utf-8") for event in events):
                    return
                await asyncio.sleep(.02)

        await asyncio.wait_for(received(), 15)


def leases(local, remote):
    app = local[0]
    service = app._messaging._run.handshake
    resolver = app._device_integrations._bundle.trust
    peer = remote[2], remote[3].device_id
    # Observe deadlines and task ownership only; never serialize key material.
    assert service._keys._ttl == resolver._ttl == 60
    assert len(service._renewals) == 1
    return service, service._keys._entries[peer][1], resolver._leases[peer].deadline


async def exercise(root):
    loop_errors = []
    loop = asyncio.get_running_loop()
    previous_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, _context: loop_errors.append(True))
    try:
        async with AsyncExitStack() as cleanup:
            clients = []
            for name in ("alice", "bob"):
                probe = Probe()
                settings = ClientSettings.from_env({}, rest_url=URL, ws_url=WS, data_dir=str(root / name))
                app = formal_application(settings, server_id=SERVER, client_factory=probe.client)
                cleanup.push_async_callback(app.close)
                username, password = "u" + uuid4().hex[:12], secrets.token_hex(16)
                await app.register(URL, username, password)
                login = await app.login(URL, username, password)
                first_token = app._auth.current_session.context.access_token
                await app.create_device_keys(name, secrets.token_bytes(32))
                bound = await app.initialize_device()
                fingerprints = (await app.initialize_trust(origin=bound.context)).value.local_fingerprints
                clients.append((app, username, login.context.scope.account_id, bound.context,
                                fingerprints, probe, first_token, settings))
            a, b = clients
            for local, remote in ((a, b), (b, a)):
                inspection = (await local[0].inspect_device_trust(remote[1], remote[3].device_id,
                                                                 origin=local[3])).value
                # Independent fingerprints come from the OTHER local device, never its directory response.
                approved = await local[0].approve_device_trust(inspection.ticket, remote[4],
                                                               confirmed=True, origin=local[3])
                assert approved.value.row.state == "trusted"
                assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED
                # Server reports remaining whole seconds, including time spent issuing the token.
                assert len(local[5].lifetimes) == 1 and 0 < local[5].lifetimes[0] <= 60, \
                    "Fixture must issue a login lasting at most one minute"
            sid = await establish(a, b)
            await exchange(a, b, sid)
            before = [leases(local, remote) for local, remote in ((a, b), (b, a))]
            runtimes = [local[0]._messaging.view.runtime_id for local in clients]
            tasks = [tuple(item[0]._renewals.values()) for item in before]
            for local in clients:
                local[5].fail_next_directory = True
            print("M2-46: idle 185 seconds, unchanged 60-second leases, one directory 503 per client", flush=True)
            started = time.monotonic()
            # No polling/UI calls or messages: only the existing background renewal may make progress.
            await asyncio.sleep(IDLE_SECONDS)
            elapsed = time.monotonic() - started
            assert elapsed > 180
            for index, (local, remote) in enumerate(((a, b), (b, a))):
                app, probe = local[0], local[5]
                after = leases(local, remote)
                assert after[0] is before[index][0], "Idle renewal replaced the handshake service"
                assert after[1] > before[index][1] + 120
                assert after[2] > before[index][2] + 120
                assert app._messaging.view.runtime_id == runtimes[index]
                assert tuple(after[0]._renewals.values()) == tasks[index], "Duplicate renewal task"
                assert probe.injected_failures == 1 and probe.refreshes >= 3
                assert app._auth.current_session.context.stamp == local[3]
                assert app._auth.current_session.context.access_token != local[6], "Login token was not renewed"
                # A separate raw client probes expiry without logging out the current application.
                try:
                    await HttpClient(local[7]).request("GET", "/users/" + quote(local[1], safe=""), token=local[6])
                except HttpResponseError as error:
                    assert error.status_code == 401
                else:
                    raise AssertionError("Original one-minute token remains usable")
            await exchange(a, b, sid)
            print("M2-46: idle exchange passed; testing authenticated reconnect and trust revocation", flush=True)
            for local in clients:
                await local[0].stop_messaging()
            await asyncio.sleep(0)
            for item in before:
                assert item[0]._closed and not item[0]._renewals and not item[0]._keys._entries
            assert all(task.done() for group in tasks for task in group), "Retired renewal task survived reconnect"
            for local in clients:
                assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED
            next_sid = await establish(a, b)
            assert next_sid != sid
            await exchange(a, b, next_sid)
            retired = a[0]._messaging._run.handshake
            decision = (await a[0].peer_revocation_view(b[2], b[3].device_id, origin=a[3])).value
            result = await a[0].revoke_peer_trust(decision.ticket, confirmed=True, origin=a[3])
            assert result.value.accepted
            assert not retired._closed and not retired._renewals and not retired._keys._entries
            try:
                await a[0].chat_send(local_id=str(uuid4()), session_id=next_sid, peer_user_id=b[2],
                                      peer_device_id=b[3].device_id, text="must remain blocked")
            except ApplicationContractError:
                pass
            else:
                raise AssertionError("Revoked peer could still send on the previous session")
            for local in clients:
                await local[0].logout()
                assert local[0]._device_integrations._bundle is None
                assert local[0]._auth._refreshing is None
            print(json.dumps({"idle_seconds": round(elapsed, 2), "lease_seconds": 60,
                              "initial_login_seconds": [local[5].lifetimes[0] for local in clients],
                              "refreshes": [local[5].refreshes for local in clients],
                              "directory_failures": [local[5].injected_failures for local in clients],
                              "idle_bidirectional": True, "reconnect_bidirectional": True,
                              "revocation_blocks_send": True, "cleanup": True}), flush=True)
        await asyncio.sleep(0)
        assert not loop_errors, "Unhandled background exception"
    finally:
        loop.set_exception_handler(previous_handler)


def test_formal_tls_idle_trust_and_login_renewal():
    assert os.environ.get("M2_RENEWAL_TLS_FIXTURE") == "1", "Use the isolated renewal Compose overlay"
    assert os.environ.get("SSL_CERT_FILE") == "/cert/relay.pem", "TLS verification must use the fixture public CA"
    with TemporaryDirectory(prefix="m2-renewal-") as folder:
        asyncio.run(asyncio.wait_for(exercise(Path(folder)), 300))
