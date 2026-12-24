"""Two real client processes and a genuine replacement process sharing its vault."""

import asyncio
import json
import secrets
import sys
from contextlib import closing
from uuid import uuid4

from client.domain.context import AccountScope
from client.storage.database import DATABASE_FILENAME, LocalDatabase
from client.storage.messages import MessageRepository
from tests.device.backend_auth import run_backend
from tests.protocol.test_messaging_adapter import Endpoint, connect


class PeerProcess:
    def __init__(self, process):
        self.process, self.serial = process, 0

    @classmethod
    async def start(cls):
        return cls(await asyncio.create_subprocess_exec(sys.executable, "-m", "tests.member2_backend.process_peer",
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE))

    async def request(self, op, **data):
        self.serial += 1
        self.process.stdin.write((json.dumps(dict(data, op=op, id=self.serial)) + "\n").encode())
        await self.process.stdin.drain()
        line = await self.process.stdout.readline()
        assert line, "Client process exited before responding"
        result = json.loads(line)
        assert result["id"] == self.serial, "Out-of-order client process response"
        assert result["ok"], "Client operation failed: " + result.get("error", "unknown")
        return result["value"]

    async def close(self):
        if self.process.returncode is not None:
            return
        try:
            result = await asyncio.wait_for(self.request("quit"), 5)
            assert result["closed"] and result["grant_cleared"]
        finally:
            if self.process.returncode is None:
                try:
                    await asyncio.wait_for(self.process.wait(), 5)
                except TimeoutError:
                    self.process.kill()
                    await self.process.wait()
        assert self.process.returncode == 0


async def wait_session(peer, session):
    while session not in await peer.request("sessions"):
        await asyncio.sleep(.01)


async def exchange(sender, recipient, remote, sid):
    local_id, text = str(uuid4()), secrets.token_hex(24)
    await sender.request("send", local_id=local_id, session=sid, user=remote["user"], device=remote["device"], text=text)
    while (row := await sender.request("outbox", local_id=local_id))["message_id"] is None:
        await asyncio.sleep(.01)
    assert text not in row["frame"]
    while (content := await recipient.request("content", message_id=row["message_id"]))["state"] != "available":
        await asyncio.sleep(.01)
    assert content["text"] == text
    return row["message_id"]


async def exercise(endpoint, server_id, root, *, capture=False):
    url, processes = f"http://{endpoint}", []
    settings, metadata = [], []
    try:
        for name in ("alice", "bob"):
            peer = await PeerProcess.start()
            processes.append(peer)
            options = {"url": url, "server_id": server_id, "root": str(root / name),
                       "username": "u" + uuid4().hex[:12], "password": secrets.token_hex(16),
                       "secret": secrets.token_hex(32)}
            settings.append(options)
        metadata = list(await asyncio.gather(*(peer.request("boot", **options, create=True)
            for peer, options in zip(processes, settings))))
        a, b = processes
        original_a, original_b = metadata
        assert original_a["pid"] != original_b["pid"]
        evidence = await asyncio.gather(*(peer.request("initialize_trust") for peer in processes))
        async def approve(local, other):
            inspected = await local.request("inspect", username=settings[other]["username"], device=metadata[other]["device"])
            assert inspected["state"] == "unverified"
            assert await local.request("approve", ticket=inspected["ticket"], evidence=evidence[other]) == "trusted"
        await asyncio.gather(approve(a, 1), approve(b, 0))
        first_connections = []
        for trace in await asyncio.gather(*(peer.request("start") for peer in processes)):
            assert trace["state"] == "connected" and trace["connection"] and trace["readers"] == 1
            assert trace["received"] == ["auth_challenge", "auth_ok"] and trace["sent"] == ["auth_proof"]
            first_connections.append(trace["connection"])
        await b.request("prepare", username=settings[0]["username"], device=original_a["device"])
        old = await a.request("handshake", username=settings[1]["username"], device=original_b["device"])
        await wait_session(a, old)
        await wait_session(b, old)
        if capture:
            password = secrets.token_hex(32)
            assert await b.request("archive", action="create", password=password) == "enabled"
        message_id = await exchange(a, b, original_b, old)
        sent_id = await exchange(b, a, original_a, old)
        if capture:
            incoming = (await b.request("content", message_id=message_id))["text"]
            outgoing = (await a.request("content", message_id=sent_id))["text"]
            assert incoming and outgoing
            for _ in range(100):
                if (await b.request("content", message_id=sent_id))["state"] == "archived_sent":
                    break
                await asyncio.sleep(.01)
            assert await b.request("content", message_id=sent_id) == {"state": "archived_sent", "text": outgoing}
            assert await b.request("provision_backup") == "key_created"
            assert await b.request("backup") == "backed_up"
        await b.close()
        assert b.process.returncode == 0
        assert await a.request("stop")
        if capture:
            database = LocalDatabase(root / "bob" / DATABASE_FILENAME)
            with closing(database.connect()) as db, db:
                assert db.execute("SELECT COUNT(*) FROM encrypted_history").fetchone()[0] == 2
                db.execute("DELETE FROM encrypted_history")
        replacement = await PeerProcess.start()
        processes.append(replacement)
        restored = await replacement.request("boot", **settings[1], create=False)
        assert restored["pid"] != original_b["pid"]
        assert restored["device"] == original_b["device"] and restored["trust"] == "ready"
        assert await replacement.request("sessions") == []
        assert (await replacement.request("content", message_id=message_id)) == {"state": "missing_keys", "text": None}
        if capture:
            assert (await replacement.request("preview"))["status"] == "key_unavailable"
            assert await replacement.request("archive", action="read", password=password) == "read_only"
            view = await replacement.request("preview")
            assert view["status"] == "preview_ready"
            assert (await replacement.request("content", message_id=message_id))["state"] == "missing_keys"
            assert (await replacement.request("restore", preview=view["preview"]))["status"] == "restored"
            assert await replacement.request("content", message_id=message_id) == {
                "state": "archived_received", "text": incoming}
            assert await replacement.request("content", message_id=sent_id) == {
                "state": "archived_sent", "text": outgoing}
            assert await replacement.request("sessions") == []
            assert await replacement.request("archive", action="lock", password="") == "locked"
            assert (await replacement.request("content", message_id=message_id))["state"] == "missing_keys"
            return
        history = await replacement.request("history", user=original_a["user"], session=old)
        assert history == {"fetched": 2, "duplicates": 2}
        traces = await asyncio.gather(a.request("start"), replacement.request("start"))
        for index, trace in enumerate(traces):
            assert trace["connection"] != first_connections[index]
            assert trace["received"] == ["auth_challenge", "auth_ok"] and trace["readers"] == 1
            assert trace["sent"] == ["auth_proof"]
        inspected = await replacement.request("inspect", username=settings[0]["username"], device=original_a["device"])
        assert inspected["state"] == "trusted"
        await replacement.request("prepare", username=settings[0]["username"], device=original_a["device"])
        fresh = await a.request("handshake", username=settings[1]["username"], device=original_b["device"])
        assert fresh != old
        await wait_session(a, fresh)
        await wait_session(replacement, fresh)
        await exchange(replacement, a, original_a, fresh)
        assert (await replacement.request("content", message_id=message_id))["state"] == "missing_keys"
    finally:
        for peer in reversed(processes):
            await peer.close()


def test_archive_restart_and_same_device_restore_without_live_session(tmp_path):
    async def scenario(endpoint, server_id, root):
        await exercise(endpoint, server_id, root, capture=True)
    run_backend(tmp_path, scenario)


def test_two_client_processes_restart_reauthenticates_and_keeps_history_ciphertext(tmp_path):
    run_backend(tmp_path, exercise)


async def backup_restart(endpoint, server_id, root):
    options = {"url": f"http://{endpoint}", "server_id": server_id, "root": str(root),
               "username": "u" + uuid4().hex[:12], "password": secrets.token_hex(16),
               "secret": secrets.token_hex(32)}
    first = await PeerProcess.start()
    try:
        original = await first.request("boot", **options, create=True)
        scope = AccountScope(options["url"], original["user"])
        database = LocalDatabase(root / DATABASE_FILENAME)
        repository = MessageRepository(database, scope)
        keys = {}
        sender, recipient = Endpoint(keys), Endpoint(keys, user=original["user"])
        try:
            raw = sender.send(recipient, sid=connect(sender, recipient))
            assert recipient.api.receive_frame(raw).plaintext == b"private-text"
            envelope = repository.save_message(dict(json.loads(raw)["data"], created_at="2026-12-19T00:00:00Z"))
        finally:
            sender.api.close()
            recipient.api.close()
        assert await first.request("backup") == "not_configured"
        assert await first.request("provision_backup") == "key_created"
        assert await first.request("backup") == "backed_up"
    finally:
        await first.close()

    with closing(database.connect()) as db, db:
        db.execute("DELETE FROM envelopes WHERE message_id=?", (envelope.id,))
    assert repository.get_message(envelope.id) is None
    second = await PeerProcess.start()
    try:
        current = await second.request("boot", **options, create=False)
        assert current["pid"] != original["pid"] and current["device"] == original["device"]
        view = await second.request("preview")
        assert view["status"] == "preview_ready" and view["inserted"] == 1 and view["preview"]
        assert repository.get_message(envelope.id) is None
        result = await second.request("restore", preview=view["preview"])
        assert result == {"status": "restored", "inserted": 1}
        assert repository.get_message(envelope.id).to_message_out() == envelope.to_message_out()
        assert await second.request("sessions") == []
        with closing(database.connect()) as db:
            assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0
    finally:
        await second.close()


def test_formal_same_device_backup_survives_process_restart(tmp_path):
    run_backend(tmp_path, backup_restart)


async def revoked_restart(endpoint, server_id, root):
    options = {"url": f"http://{endpoint}", "server_id": server_id, "root": str(root),
               "username": "u" + uuid4().hex[:12], "password": secrets.token_hex(16),
               "secret": secrets.token_hex(32)}
    first = await PeerProcess.start()
    replacement = None
    try:
        original = await first.request("boot", **options, create=True)
        await first.request("start")
        assert await first.request("revoke") == {"keys": True, "metadata": True, "server": "confirmed"}
        await first.close()
        replacement = await PeerProcess.start()
        restored = await replacement.request("boot", **options, create=False)
        assert original["pid"] != restored["pid"]
        assert restored["keys"] == restored["safety"] == "revoked"
        assert await replacement.request("start_blocked") == {"blocked": True, "connections": 0}
    finally:
        if replacement is not None:
            await replacement.close()
        await first.close()


def test_local_revocation_persists_across_real_client_process_restart(tmp_path):
    run_backend(tmp_path, revoked_restart)
