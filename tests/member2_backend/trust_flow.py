"""P2 public trust actions, real P3 messaging and disposable Backend acceptance."""

import asyncio
import secrets
from contextlib import AsyncExitStack
from dataclasses import replace
from uuid import uuid4

from client.application.context import ApplicationContractError
from client.application.formal import formal_application
from client.application.handshakes import HandshakeError
from client.application.handshake_events import HandshakeFailure
from client.application.lifecycle import LifecycleStatus
from client.application.messaging_events import PlaintextReceived
from client.config import ClientSettings
from client.crypto.key_manager import generate_x25519_keypair, serialize_public_key
from client.crypto.serialization import encode_base64
from tests.device.backend_auth import run_backend


async def exercise(endpoint, server_id, root):
    url = f"http://{endpoint}"
    async with AsyncExitStack() as cleanup:
        clients = []
        for name in ("alice", "bob"):
            app = formal_application(ClientSettings.from_env({}, rest_url=url, data_dir=str(root / name)), server_id=server_id)
            cleanup.push_async_callback(app.close)
            username, password = "u" + uuid4().hex[:12], secrets.token_hex(16)
            await app.register(url, username, password)
            login = await app.login(url, username, password)
            await app.create_device_keys(name, secrets.token_bytes(32))
            bound = await app.initialize_device()
            local = (await app.initialize_trust(origin=bound.context)).value.local_fingerprints
            clients.append((app, username, login.context.scope.account_id, bound.context, local))
        a, b = clients
        assert (await a[0].start_messaging()).status is LifecycleStatus.CONNECTED
        try:
            await a[0].start_handshake(b[1], b[3].device_id)
        except HandshakeError as error:
            assert error.reason is HandshakeFailure.UNTRUSTED
        else:
            raise AssertionError("Unverified server keys were accepted")
        for local, remote in ((a, b), (b, a)):
            inspection = (await local[0].inspect_device_trust(remote[1], remote[3].device_id, origin=local[3])).value
            assert inspection.row.state == "unverified"
            approved = await local[0].approve_device_trust(inspection.ticket, remote[4], confirmed=True, origin=local[3])
            assert approved.value.row.state == "trusted"
        for local in (a, b):
            assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED
        await b[0].prepare_peer(a[1], a[3].device_id)
        sid = (await a[0].start_handshake(b[1], b[3].device_id)).session.session_id
        for local in (a, b):
            while not any(item.session_id == sid and item.state == "active"
                          for item in (await local[0].chat_updates()).value.sessions):
                await asyncio.sleep(.01)
        await a[0].chat_send(local_id=str(uuid4()), session_id=sid, peer_user_id=b[2], peer_device_id=b[3].device_id,
                             text="explicit independent trust")
        while not any(isinstance(event, PlaintextReceived) for event in (await b[0].messaging_events()).events):
            await asyncio.sleep(.01)
        candidate = (await a[0].find_peer(b[1])).value.devices[0]
        changed = replace(candidate, x25519_public_key=encode_base64(serialize_public_key(generate_x25519_keypair()[1])))
        # Fresh directory observation: simulate a substituted X25519 public key.
        listing = (await a[0].device_trust_states((changed,), origin=a[3])).value
        assert listing.stopped and listing.rows[0].state == "key_changed"
        assert (await a[0].messaging_view()).status is LifecycleStatus.STOPPED
        assert a[0]._device_integrations._bundle is None
        try:
            await a[0].chat_send(local_id=str(uuid4()), session_id=sid, peer_user_id=b[2],
                                  peer_device_id=b[3].device_id, text="must remain blocked")
        except ApplicationContractError:
            pass
        else:
            raise AssertionError("Old Session survived a changed peer key")
        # Returning the old server value cannot automatically recover the pin.
        inspected = (await a[0].inspect_device_trust(b[1], b[3].device_id, origin=a[3])).value
        assert inspected.row.state == "key_changed"


def test_public_trust_actions_gate_real_messaging_and_retire_changed_peer(tmp_path):
    run_backend(tmp_path, exercise)
