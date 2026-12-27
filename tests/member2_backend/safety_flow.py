"""Security state reconciliation using real SDK sessions, sockets and Backend."""

import asyncio
from contextlib import AsyncExitStack
from uuid import uuid4

from client.application.lifecycle import ContentStatus, LifecycleStatus
from client.application.safety import SafetyState
from client.storage.messages import MessageRepository
from client.storage.outbox import OutboxRepository
from tests.device.backend_auth import run_backend
from tests.member2_backend.revocation_flow import client


async def exercise(endpoint, server_id, root):
    url = f"http://{endpoint}"
    async with AsyncExitStack() as cleanup:
        a, b = [await client(url, server_id, root, cleanup, name) for name in ("alice", "bob")]
        evidence = [(await item[0].initialize_trust(origin=item[3])).value.local_fingerprints for item in (a, b)]
        for index, (local, remote) in enumerate(((a, b), (b, a))):
            inspection = (await local[0].inspect_device_trust(remote[1], remote[3].device_id, origin=local[3])).value
            await local[0].approve_device_trust(inspection.ticket, evidence[1-index], confirmed=True, origin=local[3])
            assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED
        await b[0].prepare_peer(a[1], a[3].device_id)
        sid = (await a[0].start_handshake(b[1], b[3].device_id)).session.session_id
        for local in (a, b):
            while not any(item.session_id == sid and item.state == "active"
                          for item in (await local[0].chat_updates()).value.sessions):
                await asyncio.sleep(.01)
        local_id = str(uuid4())
        sent = await a[0].chat_send(local_id=local_id, session_id=sid,
            peer_user_id=b[2], peer_device_id=b[3].device_id, text="verified current session")
        assert sent.value.value.status in ("awaiting_confirmation", "terminal")
        outbox = OutboxRepository(a[0]._database, a[3].scope, a[0]._device_integrations.key_access.root)
        while (message_id := outbox.get(local_id, a[3].device_id).server_message_id) is None:
            await asyncio.sleep(.01)
        while (await b[0].local_content(message_id)).value.status is not ContentStatus.AVAILABLE:
            await asyncio.sleep(.01)
        repository = MessageRepository(b[0]._database, b[3].scope)
        before = repository.get_message(message_id).to_message_out()
        runtime = b[0]._messaging.view.runtime_id
        # Close only the public SDK session, leaving P2's cached session stale.
        await b[0]._messaging._run.handshake._bridge.close_session(sid)
        update = (await b[0].chat_updates()).value
        assert not update.sessions and update.view.runtime_id != runtime
        assert update.safety.state is SafetyState.CONNECTED
        content = (await b[0].local_content(message_id)).value
        assert content.status is ContentStatus.MISSING_KEYS and content.plaintext is None
        assert repository.get_message(message_id).to_message_out() == before
        await a[0]._messaging.close_session(sid)
        await b[0].prepare_peer(a[1], a[3].device_id)
        fresh = (await a[0].start_handshake(b[1], b[3].device_id)).session.session_id
        assert fresh != sid
        while not any(item.session_id == fresh and item.state == "active"
                      for item in (await b[0].chat_updates()).value.sessions):
            await asyncio.sleep(.01)
        assert (await b[0].local_content(message_id)).value.status is ContentStatus.MISSING_KEYS
        assert repository.get_message(message_id).to_message_out() == before


def test_closed_core_session_clears_plaintext_without_relabeling_old_history(tmp_path):
    run_backend(tmp_path, exercise)
