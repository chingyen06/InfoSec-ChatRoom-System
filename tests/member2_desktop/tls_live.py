"""Opt-in TLS/authentication/messaging gate against a disposable M2 desktop project."""

import asyncio
from contextlib import AsyncExitStack
import json
import os
from pathlib import Path
import secrets
import socket
import ssl
from tempfile import TemporaryDirectory
from uuid import uuid4

from client.application.formal import formal_application
from client.application.lifecycle import LifecycleStatus
from client.application.messaging_events import PlaintextReceived
from client.config import ClientSettings
from tests.member2_backend.renewal_flow import establish


def tls_checks():
    # The gate receives only the public certificate, just like the actual UI.
    assert not Path("/run/desktop-tls-private").exists()
    for context, hostname in ((ssl.create_default_context(), "wrong-host.test"),
                              (ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT), "server")):
        try:
            with socket.create_connection(("server", 8000), timeout=5) as tcp:
                with context.wrap_socket(tcp, server_hostname=hostname):
                    raise AssertionError("Untrusted TLS connection was accepted")
        except ssl.SSLCertVerificationError:
            pass


async def exchange(sender, receiver, sid):
    local_id, text = str(uuid4()), "桌面 TLS 雙向驗證 " + uuid4().hex
    await sender[0].chat_send(local_id=local_id, session_id=sid, peer_user_id=receiver[2],
                             peer_device_id=receiver[3].device_id, text=text)

    async def confirmed():
        received = stored = False
        while not (received and stored):
            events = (await receiver[0].messaging_events()).events
            received = received or any(isinstance(event, PlaintextReceived)
                and event.header.session_id == sid and event.plaintext == text.encode() for event in events)
            update = (await sender[0].chat_updates()).value
            stored = stored or any(row.local_id == local_id and row.state == "stored" for row in update.outbox)
            await asyncio.sleep(.02)

    await asyncio.wait_for(confirmed(), 20)


async def exercise(root):
    url, ws = "https://server:8000", "wss://server:8000/ws"
    server = os.environ["CHAT_CLIENT_SERVER_ID"]
    async with AsyncExitStack() as cleanup:
        clients = []
        for name in ("alice", "bob"):
            settings = ClientSettings(url, ws, root / name)
            app = formal_application(settings, server_id=server)
            cleanup.push_async_callback(app.close)
            username, password = "tls" + uuid4().hex[:12], secrets.token_hex(16)
            await app.register(url, username, password)
            login = await app.login(url, username, password)
            await app.create_device_keys(name, secrets.token_bytes(32))
            context = (await app.initialize_device()).context
            pins = (await app.initialize_trust(origin=context)).value.local_fingerprints
            clients.append((app, username, login.context.scope.account_id, context, pins))
        a, b = clients
        for local, remote in ((a, b), (b, a)):
            inspected = (await local[0].inspect_device_trust(remote[1], remote[3].device_id, origin=local[3])).value
            result = await local[0].approve_device_trust(inspected.ticket, remote[4], confirmed=True, origin=local[3])
            assert result.value.row.state == "trusted"
            assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED
        await a[0].prepare_peer(b[1], b[3].device_id)
        sid = await establish(a, b)
        await exchange(a, b, sid)
        await exchange(b, a, sid)
        original = [local[0]._messaging.view.runtime_id for local in clients]
        for local in clients:
            await local[0].stop_messaging()
        for index, local in enumerate(clients):
            assert (await local[0].start_messaging()).status is LifecycleStatus.CONNECTED
            assert local[0]._messaging.view.runtime_id != original[index]
        await a[0].prepare_peer(b[1], b[3].device_id)
        new_sid = await establish(a, b)
        assert new_sid != sid
        await exchange(a, b, new_sid)
        await exchange(b, a, new_sid)
        for local in clients:
            await local[0].logout()
            assert local[0]._device_integrations._bundle is None


def main():
    assert os.environ.get("M2_DESKTOP_TLS_ACCEPTANCE") == "1", "Use only a disposable M2 desktop project"
    assert os.environ.get("SSL_CERT_FILE") == "/run/desktop-tls-public/server.crt"
    tls_checks()
    with TemporaryDirectory(prefix="m2-desktop-tls-") as folder:
        asyncio.run(exercise(Path(folder)))
    print(json.dumps({"tls_hostname_rejection": True, "unknown_ca_rejection": True,
        "client_has_no_tls_private_key": True, "formal_device_authentication": True,
        "bidirectional_chinese_and_sender_echo": True, "fresh_session_after_reconnect": True,
        "logout_cleanup": True}))


if __name__ == "__main__":
    main()
