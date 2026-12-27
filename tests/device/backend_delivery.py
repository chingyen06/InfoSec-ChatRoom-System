"""Authenticated offline delivery through the isolated backend_auth runner."""

import asyncio
import json
import secrets
from contextlib import AsyncExitStack

from client.application.handshake_events import HandshakeFailure, HandshakeIssue
from client.application.messaging_events import SenderEchoReceived
from tests.device.backend_auth import run_backend
from tests.device.backend_trust import Participant


class DeliveryClient(Participant):
    def __init__(self):
        super().__init__()
        self.echoes = asyncio.Queue()
        self.issues = asyncio.Queue()

    def publish(self, event):
        super().publish(event)
        if isinstance(event, SenderEchoReceived):
            self.echoes.put_nowait(json.loads(event.raw_frame)["data"])
        if isinstance(event, HandshakeIssue):
            self.issues.put_nowait(event.reason)

    async def history(self, peer, sid):
        result = await self.auth.request("GET", "/messages", params={
            "peer_id": peer.user, "device_id": self.device, "session_id": sid,
        })
        return result.value


async def handshake(sender, recipient):
    sender.active.clear()
    await recipient.service.prepare_peer(sender.username, sender.device)
    start = await sender.service.start_handshake(recipient.username, recipient.device)
    await asyncio.gather(sender.active.wait(), recipient.active.wait())
    return start.session.session_id


async def exercise(endpoint, server_id, root):
    async with AsyncExitStack() as cleanup:
        a, b = DeliveryClient(), DeliveryClient()
        for local in (a, b):
            await local.start(endpoint, server_id, root, cleanup)
        await a.approve(b)
        await b.approve(a)
        sid = await handshake(a, b)
        await b.service.close()
        payload = secrets.token_hex(32).encode()
        queued = await a.service.prepare_message(session_id=sid, peer_user_id=b.user,
                                                 peer_device_id=b.device, plaintext=payload)
        await a.service.send_prepared(queued)
        echo = await a.echoes.get()
        data = json.loads(queued.raw_frame)["data"]
        assert set(data) == {"version", "session_id", "recipient_id", "recipient_device_id",
                             "sequence", "signature", "ciphertext", "nonce"}
        assert data["version"] == 2 and data["session_id"] == sid
        assert payload.decode() not in queued.raw_frame
        assert echo == dict(data, type="message", id=echo["id"], created_at=echo["created_at"],
                            sender_id=a.user, sender_device_id=a.device)
        assert await a.history(b, sid) == await b.history(a, sid) == [echo]
        assert a.inbox.empty()

        # A fresh authenticated socket has no keys for the earlier session.
        await b.connect(cleanup)
        fresh = await handshake(a, b)
        assert fresh != sid
        await a.service.replay_prepared(queued)
        assert await a.echoes.get() == echo
        assert await b.issues.get() is HandshakeFailure.PROTOCOL_FAILED
        assert await b.history(a, sid) == [echo]
        assert b.inbox.empty()
        current = await a.service.prepare_message(session_id=fresh, peer_user_id=b.user,
                                                  peer_device_id=b.device, plaintext=b"fresh")
        await a.service.send_prepared(current)
        assert await b.inbox.get() == b"fresh"
        assert (await a.echoes.get())["session_id"] == fresh


def test_offline_history_echo_and_retry_after_reconnect(vault_root):
    run_backend(vault_root, exercise)
