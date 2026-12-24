"""Private stdin/stdout test actor. Credentials never enter argv, files or logs."""

import asyncio
import json
import os
import sys
from unittest.mock import patch

from client.application.formal import formal_application
from client.application.safety import SafetyBlocked
from client.application.revocation_policy import RevocationBlocked
from client.config import ClientSettings
from client.device.trust import Fingerprints
from client.storage.outbox import OutboxRepository
from client.transport.websocket_backend import connect_websocket
from tests.member2_backend.device_reconnect import TraceSocket


async def main():
    app, sockets = None, []
    async def connector(url, **options):
        socket = TraceSocket(await connect_websocket(url, **options))
        sockets.append(socket)
        return socket

    async def dispatch(request):
        nonlocal app
        op = request["op"]
        if op == "boot":
            app = formal_application(ClientSettings.from_env({}, rest_url=request["url"], data_dir=request["root"]),
                                     server_id=request["server_id"])
            if request["create"]:
                await app.register(request["url"], request["username"], request["password"])
            await app.login(request["url"], request["username"], request["password"])
            secret = bytes.fromhex(request["secret"])
            if request["create"]:
                await app.create_device_keys("process-peer", secret)
            else:
                unlocked = (await app.unlock_device_keys(secret)).value
                if not unlocked.unlocked:
                    return {"pid": os.getpid(), "keys": unlocked.status,
                            "safety": (await app.client_safety()).value.state}
            context = (await app.initialize_device()).context
            return {"pid": os.getpid(), "device": context.device_id, "user": context.scope.account_id,
                    "trust": (await app.trust_view(origin=context)).value.status}
        context = app._auth.current_session.context.stamp
        if op == "archive":
            return (await app.manage_archive(origin=context, action=request["action"],
                secret=bytes.fromhex(request["password"]), confirmed=True)).value
        if op == "provision_backup":
            return (await app.change_backup_key(origin=context, confirmed=True)).value.status
        if op == "backup":
            return (await app.create_backup("history.enc", origin=context)).value.status
        if op == "preview":
            result = (await app.preview_restore("history.enc", origin=context)).value
            return {"status": result.status, "preview": result.preview_id, "inserted": result.inserted}
        if op == "restore":
            result = (await app.restore_backup("history.enc", request["preview"], origin=context)).value
            return {"status": result.status, "inserted": result.inserted}
        if op == "initialize_trust":
            fp = (await app.initialize_trust(origin=context)).value.local_fingerprints
            return {"x25519": fp.x25519, "ed25519": fp.ed25519}
        if op == "inspect":
            value = (await app.inspect_device_trust(request["username"], request["device"], origin=context)).value
            return {"ticket": value.ticket, "state": value.row.state}
        if op == "approve":
            value = await app.approve_device_trust(request["ticket"], Fingerprints(**request["evidence"]),
                                                  confirmed=True, origin=context)
            return value.value.row.state
        if op == "start":
            value = await app.start_messaging()
            trace = sockets[-1]
            return {"state": value.status, "runtime": value.runtime_id, "connection": trace.accepted_connection,
                    "received": trace.received[:], "sent": trace.sent[:], "readers": trace.max_readers}
        if op == "stop":
            await app.stop_messaging()
            return all(socket.closed for socket in sockets)
        if op == "revoke":
            value = (await app.revoke_local_device(context.device_id, confirmed=True, server=True, origin=context)).value
            return {"keys": value.keys, "metadata": value.metadata, "server": value.server}
        if op == "start_blocked":
            try:
                await app.start_messaging()
            except (SafetyBlocked, RevocationBlocked):
                return {"blocked": True, "connections": len(sockets)}
            raise AssertionError("Revoked client connected")
        if op == "prepare":
            await app.prepare_peer(request["username"], request["device"])
            return True
        if op == "handshake":
            return (await app.start_handshake(request["username"], request["device"])).session.session_id
        if op == "sessions":
            return [row.session_id for row in (await app.chat_updates()).value.sessions if row.state == "active"]
        if op == "send":
            await app.chat_send(local_id=request["local_id"], session_id=request["session"],
                peer_user_id=request["user"], peer_device_id=request["device"], text=request["text"])
            return True
        if op == "outbox":
            row = OutboxRepository(app._database, context.scope, app._device_integrations.key_access.root).get(
                request["local_id"], context.device_id)
            return {"message_id": row.server_message_id, "state": row.state.value, "session": row.session_id,
                    "frame": row.frame_json}
        if op == "content":
            value = (await app.local_content(request["message_id"])).value
            return {"state": value.status, "text": value.plaintext.decode() if value.plaintext is not None else None}
        if op == "history":
            value = (await app.refresh_recent_history(request["user"], device_id=context.device_id,
                                                      session_id=request["session"])).value
            return {"fetched": value.fetched, "duplicates": value.duplicates}
        if op == "quit":
            await app.close()
            return {"closed": all(socket.closed for socket in sockets),
                    "grant_cleared": not app._device_integrations.key_access.is_unlocked(context)}
        raise ValueError("Unknown test command")

    try:
        with patch("client.device.integration.connect_websocket", connector):
            while line := await asyncio.to_thread(sys.stdin.readline):
                request = json.loads(line)
                try:
                    result = {"id": request["id"], "ok": True, "value": await dispatch(request)}
                except Exception as error:
                    result = {"id": request["id"], "ok": False, "error": type(error).__name__}
                print(json.dumps(result), flush=True)
                if request["op"] == "quit":
                    break
    finally:
        if app is not None:
            await app.close()


if __name__ == "__main__":
    asyncio.run(main())
