"""Formal providers and real server errors preserve unrelated peer traffic."""

import asyncio
import httpx
import os
import socket
from contextlib import AsyncExitStack
from pathlib import Path
from uuid import uuid4

import pytest
import uvicorn

from client.application.lifecycle import LifecycleStatus
from client.application.outbox_events import OutboxNotice
from client.device.trust import TrustState
from client.storage.outbox import OutboxRepository, OutboxState
from tests.member2_backend.revocation_flow import client
from tests.member2_backend.renewal_flow import establish, exchange


async def exercise(endpoint, server_id, root):
    url = f"http://{endpoint}"
    async with AsyncExitStack() as cleanup:
        clients = [await client(url, server_id, root, cleanup, name) for name in ("alice", "bob", "carol")]
        pins = [(await local[0].initialize_trust(origin=local[3])).value.local_fingerprints for local in clients]
        for left, right in ((0, 1), (1, 0), (0, 2), (2, 0)):
            local, remote = clients[left], clients[right]
            inspection = (await local[0].inspect_device_trust(remote[1], remote[3].device_id, origin=local[3])).value
            await local[0].approve_device_trust(inspection.ticket, pins[right], confirmed=True, origin=local[3])
        a, b, c = clients
        for local in clients:
            assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED
        ab, ac = await establish(a, b), await establish(a, c)
        await exchange(a, c, ac)
        run, runtime, bundle = a[0]._messaging._run, a[0]._messaging.view.runtime_id, a[0]._device_integrations._bundle
        # Device revocation correctly cancels its bound application's REST work.
        # Model an independent server-side revocation, as the existing 4403 test does.
        async with httpx.AsyncClient(base_url=url, trust_env=False) as external:
            response = await external.delete("/devices/" + b[3].device_id,
                headers={"Authorization": "Bearer " + b[0]._auth.current_session.context.access_token})
            response.raise_for_status()
        identifier = str(uuid4())
        await a[0].chat_send(local_id=identifier, session_id=ab, peer_user_id=b[2],
                            peer_device_id=b[3].device_id, text="real server reference")

        async def hinted():
            while True:
                events = (await a[0].messaging_events()).events
                for event in events:
                    if isinstance(event, OutboxNotice):
                        return event
                await asyncio.sleep(.01)

        notice = await asyncio.wait_for(hinted(), 10)
        repository = OutboxRepository(a[0]._database, a[3].scope, a[0]._device_integrations.key_access.root)
        row = repository.get(identifier, a[3].device_id)
        assert (notice.context, notice.local_id, notice.recipient_device_id, notice.session_id, notice.sequence, notice.code) == (
            a[3], identifier, b[3].device_id, ab, row.sequence, "device_revoked")
        assert row.state is OutboxState.SENDING and row.attempt_count == 1
        assert a[0]._messaging._run is run and a[0]._messaging.view.runtime_id == runtime
        assert a[0]._device_integrations._bundle is bundle
        assert a[0]._revocation_policy.allowed(a[3], b[2], b[3].device_id)
        store = await a[0]._device_integrations.trust_store(a[3])
        assert (await store.lookup(b[2], b[3].device_id)).state is TrustState.TRUSTED
        await exchange(a, c, ac)
        current = repository.get(identifier, a[3].device_id)
        assert (current.frame_json, current.attempt_count, current.session_id, current.sequence) == (
            row.frame_json, 1, ab, row.sequence)
        assert current.state in (OutboxState.SENDING, OutboxState.UNKNOWN)
        assert a[0]._messaging.view.status is LifecycleStatus.CONNECTED


def test_real_error_ref_identifies_only_attempted_packet_without_revoking_or_disconnecting_other_peers(tmp_path):
    # Three formal clients can exceed P3's 30-second two-client fixture budget.
    # This M2-owned watchdog never changes production clocks or trust leases.
    directory = os.environ.get("P33_TEST_DATA_DIR")
    assert (os.environ.get("RUN_FORMAL_BACKEND_INTEGRATION") == "1"
            and os.environ.get("POSTGRES_HOST") == "127.0.0.1" and directory), "Use the disposable formal stack"
    from app.config import settings
    from app.database import database
    from app.main import app

    with database.engine.connect() as connection:
        actual = connection.exec_driver_sql("SHOW data_directory").scalar_one()
        assert Path(directory).samefile(actual), "Unexpected PostgreSQL cluster"

    async def scenario():
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            endpoint = f"127.0.0.1:{listener.getsockname()[1]}"
            server = uvicorn.Server(uvicorn.Config(app, access_log=False, log_level="error"))
            task = asyncio.create_task(server.serve(sockets=[listener]))
            try:
                async with asyncio.timeout(90):
                    while not server.started:
                        if task.done():
                            await task
                            pytest.fail("Server did not start")
                        await asyncio.sleep(.01)
                    await exercise(endpoint, settings.server_id, tmp_path)
            finally:
                server.should_exit = True
                await task

    asyncio.run(scenario())
