"""M2 opt-in archive expiry acceptance against the disposable real TLS fixture.

Only archive-retention clocks advance. Login, device and Server clocks remain real.
The expiry case issues a valid short-lived grant and waits for its actual expiry.
"""

import asyncio
import json
import os
import subprocess
import tempfile
import time
import tkinter as tk
from contextlib import AsyncExitStack, closing
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import pytest

from client.application.backups import BackupStatus
from client.application.formal import formal_application
from client.application.lifecycle import LifecycleStatus
from client.application.messaging_events import PlaintextReceived
from client.config import ClientSettings
from client.device.archive_keys import RETENTION
from client.device.backup_keys import KeyState
from client.recovery.errors import AuthorizationRequiredError, BackupCryptoError
from client.transport.http_client import HttpClient, HttpResponseError
from tests.device.desktop_live import Controls


URL, WS, SERVER = "https://relay:8443", "wss://relay:8443/ws", "recovery-gate"


@dataclass(repr=False)
class Device:
    app: object
    ctx: object
    username: str
    pins: object


async def enroll(stack, root, name, username, password, *, register):
    directory = root / name
    directory.mkdir(mode=0o700)
    app = formal_application(ClientSettings(URL, WS, directory), server_id=SERVER)
    stack.push_async_callback(app.close)
    if register:
        await app.register(URL, username, password)
    await app.login(URL, username, password)
    await app.create_device_keys(name, os.urandom(32))
    ctx = (await app.initialize_device()).context
    pins = (await app.initialize_trust(origin=ctx)).value.local_fingerprints
    return Device(app, ctx, username, pins)


def rows(device):
    with closing(device.app._database.connect()) as db:
        return dict(db.execute("SELECT message_id,raw_json FROM envelopes"))


def copies(device):
    with closing(device.app._database.connect()) as db:
        return dict(db.execute("SELECT message_id,captured FROM encrypted_history"))


def no_import(device):
    assert not rows(device) and not copies(device), "Failed operation partially imported data"
    with closing(device.app._database.connect()) as db:
        assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='recovery_transfers'").fetchone():
            assert not db.execute("SELECT 1 FROM recovery_transfers WHERE state='consumed'").fetchone()


def assert_files(saved):
    assert all(sha256(path.read_bytes()).hexdigest() == digest for path, digest in saved.items()), \
        "Restore or transfer changed a source backup"


async def content(device, original, captured, markers):
    assert rows(device) == original, "Original encrypted envelopes changed"
    assert copies(device) == {markers[1][0]: captured[markers[1][0]]}, "Retention was extended or wrong copy kept"
    assert (await device.app.local_content(markers[0][0])).value.plaintext is None
    assert (await device.app.local_content(markers[1][0])).value.plaintext == markers[1][1]
    assert not (await device.app.chat_updates()).value.sessions, "Recovery recreated an old chat Session"
    with closing(device.app._database.connect()) as db:
        assert db.execute("SELECT COUNT(*) FROM outbox").fetchone()[0] == 0


async def setup(stack, root, clock):
    account, password = "b" + uuid4().hex[:12], os.urandom(16).hex()
    a = await enroll(stack, root, "sender", "a" + uuid4().hex[:12], os.urandom(16).hex(), register=True)
    source = await enroll(stack, root, "source", account, password, register=True)
    target = await enroll(stack, root, "target", account, password, register=False)
    for local, remote in ((a, source), (source, a), (source, target), (target, source)):
        inspection = (await local.app.inspect_device_trust(remote.username, remote.ctx.device_id,
                                                           origin=local.ctx)).value
        result = await local.app.approve_device_trust(inspection.ticket, remote.pins, confirmed=True, origin=local.ctx)
        assert result.value.row.state == "trusted"
    assert (await source.app.change_backup_key(origin=source.ctx, confirmed=True)).value.status is BackupStatus.KEY_CREATED
    for local in (source, target):
        assert (await local.app.manage_archive(origin=local.ctx, action="create", secret=os.urandom(32),
                                               confirmed=True)).value == "enabled"
    for local in (a, source, target):
        assert (await local.app.start_messaging()).status is LifecycleStatus.CONNECTED
    await source.app.prepare_peer(a.username, a.ctx.device_id)
    sid = (await a.app.start_handshake(source.username, source.ctx.device_id)).session.session_id
    async with asyncio.timeout(25):
        for local in (a, source):
            while not any(item.session_id == sid and item.state == "active"
                          for item in (await local.app.chat_updates()).value.sessions):
                await asyncio.sleep(.02)
    markers = []
    for offset in (0, 3600):
        clock[0] = offset
        marker = ("m247-synthetic-" + uuid4().hex).encode()
        await a.app.chat_send(local_id=str(uuid4()), session_id=sid, peer_user_id=source.ctx.scope.account_id,
                              peer_device_id=source.ctx.device_id, text=marker.decode())
        async with asyncio.timeout(15):
            while True:
                events = (await source.app.messaging_events()).events
                matched = [event for event in events if isinstance(event, PlaintextReceived) and event.plaintext == marker]
                if matched:
                    markers.append((matched[0].unsigned_server_id, marker))
                    break
                await asyncio.sleep(.02)
    original, captured = rows(source), copies(source)
    assert len(original) == len(captured) == 2
    for name in ("archive.enc", "other.enc"):
        result = (await source.app.create_backup(name, origin=source.ctx)).value
        assert result.status is BackupStatus.BACKED_UP and result.total == 2
    folder = source.app._settings.data_dir / "backups" / sha256(URL.encode()).hexdigest() / source.ctx.scope.account_id
    saved = {path: sha256(path.read_bytes()).hexdigest() for path in folder.glob("*.enc")}
    assert len(saved) == 2
    return source, target, original, captured, markers, saved, folder


async def prepare_transfer(source, target, clock, phase):
    dialog = str(uuid4())

    async def action(local, step, **inputs):
        return (await local.app.transfer(step, dialog=dialog, origin=local.ctx, **inputs)).value

    authority = await action(source, "enroll", peer=target.ctx.device_id, backup="archive.enc", confirmed=True)
    request = await action(target, "request", peer=authority.code, backup="archive.enc", confirmed=True)
    if phase in ("source", "ui-source"):
        clock[0] = RETENTION + 10
    challenge = await action(source, "offer", code=request.code, backup="archive.enc")
    assert challenge.omitted == (1 if phase == "source" else 0)
    decision = await action(target, "review", code=challenge.code)
    proof = await action(target, "confirm", review=decision.review, confirmed=True)
    check = await action(source, "review", code=proof.code)
    assert check.review == decision.review
    assert (await action(source, "confirm", review=check.review, confirmed=True)).stage == "sent"
    terms = source.app._transfer.session.terms
    return action, terms


async def exercise(root, phase, clock):
    loop_errors = []
    loop = asyncio.get_running_loop()
    old_handler = loop.get_exception_handler()
    loop.set_exception_handler(lambda _loop, _ctx: loop_errors.append(True))
    try:
        async with AsyncExitStack() as stack:
            source, target, original, captured, markers, saved, folder = await setup(stack, root, clock)
            metric = {"phase": phase}
            if phase.startswith("same-"):
                name = "archive.enc"
                if phase == "same-create":
                    clock[0] = RETENTION + 10
                    created = (await source.app.create_backup("late.enc", origin=source.ctx)).value
                    assert created.status is BackupStatus.BACKED_UP and created.total == 2
                    metric["creation_omitted_reported"] = created.copies_omitted
                    name = "late.enc"
                await source.app.stop_messaging()
                # Simulated loss in this disposable local database, after clearing live plaintext.
                with closing(source.app._database.connect()) as db, db:
                    db.execute("DELETE FROM envelopes")
                if phase == "same-preview":
                    clock[0] = RETENTION + 10
                preview = (await source.app.preview_restore(name, origin=source.ctx)).value
                assert preview.status is BackupStatus.PREVIEW_READY and preview.inserted == 2
                assert preview.copies_omitted == (1 if phase == "same-preview" else 0)
                assert not rows(source) and not copies(source)
                clock[0] = RETENTION + 10
                result = (await source.app.restore_backup(name, preview.preview_id, origin=source.ctx)).value
                assert result.status is BackupStatus.RESTORED and result.inserted == 2
                assert result.copies_omitted == (0 if phase == "same-create" else 1)
                await content(source, original, captured, markers)
                metric["restored_omitted"] = result.copies_omitted
            elif phase == "backup-key":
                security = source.app._backups._security
                keys = await security.backup_keys(source.ctx)
                key = keys.get_active_key_id(UUID(source.ctx.scope.account_id))
                await security.retire(source.ctx, key, KeyState.REVOKED)
                result = (await source.app.preview_restore("archive.enc", origin=source.ctx)).value
                assert result.status is BackupStatus.KEY_UNAVAILABLE and result.preview_id is None
                assert rows(source) == original
                no_import(target)
            else:
                if phase == "locked":
                    assert (await source.app.manage_archive(origin=source.ctx, action="lock")).value == "locked"
                if phase == "corrupt":
                    path = folder / "archive.enc"
                    data = json.loads(path.read_bytes())
                    data["ciphertext"] = ("A" if data["ciphertext"][0] != "A" else "B") + data["ciphertext"][1:]
                    path.write_bytes(json.dumps(data, separators=(",", ":")).encode())
                    saved[path] = sha256(path.read_bytes()).hexdigest()
                if phase in ("locked", "corrupt"):
                    with pytest.raises((AuthorizationRequiredError, BackupCryptoError)):
                        await prepare_transfer(source, target, clock, phase)
                    no_import(target)
                else:
                    action, terms = await prepare_transfer(source, target, clock, phase)
                    if phase == "receive":
                        clock[0] = RETENTION + 10
                    preview = await action(target, "receive")
                    assert preview.stage == "restore" and preview.count == 2
                    assert preview.omitted == (1 if phase == "receive" else 0)
                    no_import(target)
                    if phase in ("grant", "cancel"):
                        if phase == "cancel":
                            await action(source, "cancel")
                        else:
                            await asyncio.sleep(max(0, terms.expires - time.time()) + .3)
                        token = target.app._auth.current_session.context.access_token
                        with pytest.raises(HttpResponseError) as error:
                            await HttpClient(target.app._settings).request("GET", "/recovery/transfers/" + terms.grant_id,
                                                                          token=token)
                        assert error.value.status_code == 410
                        with pytest.raises((AuthorizationRequiredError, HttpResponseError)):
                            await action(target, "restore", confirmed=True)
                        no_import(target)
                        metric["server_rejected"] = 410
                    else:
                        clock[0] = RETENTION + 10
                        result = await action(target, "restore", confirmed=True)
                        assert result.stage == "done" and result.count == 2
                        assert result.omitted == (0 if phase == "source" else 1)
                        await content(target, original, captured, markers)
                        metric.update(source_omitted=1 if phase == "source" else 0, target_omitted=result.omitted)
                assert rows(source) == original
            assert_files(saved)
            print(json.dumps(metric, sort_keys=True), flush=True)
        await asyncio.sleep(0)
        assert not loop_errors, "Unhandled background exception"
    finally:
        loop.set_exception_handler(old_handler)


def fixture_clocks(monkeypatch):
    assert os.environ.get("M2_ARCHIVE_TLS_FIXTURE") == "1", "Use compose.member2.archive-test.yml"
    assert os.environ.get("SSL_CERT_FILE") == "/cert/relay.pem", "Verified fixture TLS is required"
    clock = [0]
    for name in ("client.device.archive.time", "client.storage.archives.time"):
        monkeypatch.setattr(name, lambda: time.time() + clock[0])
    return clock


@pytest.mark.parametrize("phase", ["source", "receive", "confirm", "same-preview", "same-confirm", "same-create",
                                    "grant", "cancel", "locked", "backup-key", "corrupt"])
def test_real_application_archive_expiry(monkeypatch, phase):
    clock = fixture_clocks(monkeypatch)
    if phase == "grant":
        # A normal signed grant within the Server's accepted 300-second maximum.
        monkeypatch.setattr("client.device.recovery_authorization.MAX_LIFETIME", 10)
    with tempfile.TemporaryDirectory(prefix="m247-live-") as folder:
        asyncio.run(asyncio.wait_for(exercise(Path(folder), phase, clock), 180))


async def exercise_tk(root, clock):
    async with AsyncExitStack() as stack:
        source, target, original, captured, markers, saved, _ = await setup(stack, root, clock)
        display = subprocess.Popen(["Xvfb", ":98", "-screen", "0", "1280x900x24", "-nolisten", "tcp"])
        window = None
        try:
            for _ in range(100):
                if subprocess.run(["xdpyinfo", "-display", ":98"], stdout=subprocess.DEVNULL,
                                  stderr=subprocess.DEVNULL).returncode == 0:
                    break
                await asyncio.sleep(.05)
            assert display.poll() is None
            window = tk.Tk(screenName=":98")
            window.withdraw()
            s, t = Controls(window, source.app, source.ctx, "archive.enc"), Controls(window, target.app, target.ctx, "archive.enc")
            with patch("tkinter.messagebox.askyesno", return_value=True):
                authority = await s.press("來源指定新裝置", target.ctx.device_id)
                request = await t.press("新裝置提出請求", authority)
                clock[0] = RETENTION + 10
                challenge = await s.press("來源裝置建立挑戰", request)
                assert "1 則歷史副本" in s.view.hint.get()
                proof = await t.press("核對指紋", challenge)
                await s.press("核對指紋", proof)
                await t.press("下載及預覽")
                assert "可新增 2 筆密文信封" in t.view.hint.get()
                assert "不是可讀訊息數" in t.view.hint.get()
                no_import(target)
                await t.press("確認匯入")
                assert t.view.stage == "done" and "已匯入 2 筆密文信封" in t.view.hint.get()
                await s.press("完成並關閉")
            await content(target, original, captured, markers)
            assert_files(saved)
        finally:
            if window is not None:
                window.destroy()
            display.terminate()
            display.wait(timeout=10)


def test_real_tk_expired_copy_keeps_envelopes_and_valid_history(monkeypatch):
    clock = fixture_clocks(monkeypatch)
    with tempfile.TemporaryDirectory(prefix="m247-tk-") as folder:
        asyncio.run(asyncio.wait_for(exercise_tk(Path(folder), clock), 180))
