"""Explicit P3 runner gate for P2 normal composition; requires a disposable DB."""

import asyncio
import secrets
from contextlib import AsyncExitStack
from uuid import uuid4

from client.application.device_initialization import DeviceInitStatus
from client.application.formal import formal_application
from client.application.handshakes import HandshakeError
from client.application.handshake_events import HandshakeFailure
from client.application.lifecycle import LifecycleStatus
from client.application.messaging_events import PlaintextReceived
from client.config import ClientSettings
from client.device.identity import device_fingerprints
from client.device.trust import Fingerprints
from tests.device.backend_auth import run_backend


async def exercise(endpoint, server_id, root):
    url = f"http://{endpoint}"
    async with AsyncExitStack() as cleanup:
        clients = []
        for name in ("alice", "bob"):
            directory = root / name
            directory.mkdir(mode=0o700)
            settings = ClientSettings.from_env({}, rest_url=url, data_dir=str(directory))
            app = formal_application(settings, server_id=server_id)
            cleanup.push_async_callback(app.close)
            username, password = "u" + uuid4().hex[:12], secrets.token_hex(16)
            await app.register(url, username, password)
            login = await app.login(url, username, password)
            await app.create_device_keys(name, secrets.token_bytes(32))
            initialized = await app.initialize_device()
            assert initialized.value.status is DeviceInitStatus.READY
            services = app._device_integrations
            assert not list(directory.rglob("trust.v1"))
            store = await services.trust_store(initialized.context)
            # Test-only explicit initialization and separate local fingerprint evidence.
            await store.initialize()
            material = await services.key_access.load_material(initialized.context.scope)
            evidence = Fingerprints(*device_fingerprints(initialized.context.scope, material))
            assert (await app.start_messaging()).status is LifecycleStatus.CONNECTED
            clients.append((app, username, login.context.scope.account_id, initialized.context, store, evidence))
        a, b = clients
        try:
            await a[0].prepare_peer(b[1], b[3].device_id)
        except HandshakeError as error:
            assert error.reason is HandshakeFailure.UNTRUSTED
        else:
            raise AssertionError("Server keys were automatically trusted")
        for local, peer in ((a, b), (b, a)):
            lookup = await local[0].find_peer(peer[1])
            candidate = next(item for item in lookup.value.devices if item.device_id == peer[3].device_id)
            await local[4].approve(candidate, peer[5])
        await b[0].prepare_peer(a[1], a[3].device_id)
        sid = (await a[0].start_handshake(b[1], b[3].device_id)).session.session_id
        for local in (a, b):
            while not any(item.session_id == sid and item.state == "active"
                          for item in (await local[0].chat_updates()).value.sessions):
                await asyncio.sleep(.01)
        for sender, receiver in ((a, b), (b, a)):
            text = secrets.token_hex(20)
            await sender[0].chat_send(local_id=str(uuid4()), session_id=sid,
                peer_user_id=receiver[2], peer_device_id=receiver[3].device_id, text=text)
            while True:
                events = (await receiver[0].messaging_events()).events
                received = [event for event in events if isinstance(event, PlaintextReceived)]
                if received:
                    assert received[0].plaintext == text.encode()
                    break
                await asyncio.sleep(.01)
        retired = a[0]._device_integrations._bundle
        await a[0].logout()
        assert a[0]._device_integrations._bundle is None
        assert not a[0]._device_integrations.key_access.is_unlocked(a[3])
        assert not retired.jobs


def test_formal_composition_real_authentication_bidirectional_and_cleanup(tmp_path):
    run_backend(tmp_path, exercise)
