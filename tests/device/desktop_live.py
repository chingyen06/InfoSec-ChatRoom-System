"""Explicit normal application acceptance in the isolated TLS Compose network."""

import asyncio
from contextlib import AsyncExitStack
import os
from uuid import uuid4
import subprocess
import time
import tkinter as tk
from types import SimpleNamespace
from unittest.mock import patch

from client.ui.desktop_transfer import TransferWindow
from client.ui.worker import Reply

import pytest

from client.application.backups import BackupStatus
from client.application.formal import formal_application
from client.application.lifecycle import LifecycleStatus
from client.application.messaging_events import PlaintextReceived
from client.config import ClientSettings
from client.recovery.errors import AuthorizationRequiredError
from tests.device.recovery_live import SERVER, URL, WS


class Controls:
    """Drive real Tk widgets against the live app, dispatching worker calls on this test loop."""

    def __init__(self, root, app, ctx, name):
        self.app = app
        self.calls = []
        parent = SimpleNamespace(refresh_conversations=lambda: None, refresh_history=lambda: None)
        dialog = SimpleNamespace(window=root, worker=self, context=ctx, parent=parent, filename=tk.StringVar(value=name))
        self.view = TransferWindow(dialog)

    def submit(self, channel, operation, *, report_discard=False):
        assert report_discard
        self.calls.append((channel, operation))

    async def press(self, label, data=""):
        self.view.input.insert("1.0", data)
        button, = [b for b in self.view.actions.winfo_children() if b.cget("text") == label]
        button.invoke()
        assert self.calls
        while self.calls:
            channel, operation = self.calls.pop(0)
            self.view.reply(Reply(channel, await operation(self.app)))
            self.view.window.update()
        return self.view.output.get("1.0", "end-1c")


async def via_tk(s, cs, t, ct, name):
    root = tk.Tk()
    root.withdraw()
    try:
        source = Controls(root, s, cs, name)
        target = Controls(root, t, ct, name)
        with patch("tkinter.messagebox.askyesno", return_value=True) as consent:
            authority = await source.press("來源指定新裝置", ct.device_id)
            request = await target.press("新裝置提出請求", authority)
            challenge = await source.press("來源裝置建立挑戰", request)
            proof = await target.press("核對指紋", challenge)
            await source.press("核對指紋", proof)
            assert source.view.stage == "sent"
            await target.press("下載及預覽")
            assert target.view.stage == "restore"
            await target.press("確認匯入")
            assert target.view.stage == "done"
            await source.press("完成並關閉")
            assert consent.call_count == 5
            assert consent.call_args_list[2].args == consent.call_args_list[3].args
    finally:
        root.destroy()


async def exercise(root):
    async with AsyncExitStack() as stack:
        async def enroll(name, username, password, register):
            path = root / name
            path.mkdir(mode=0o700)
            app = formal_application(ClientSettings(URL, WS, path), server_id=SERVER)
            stack.push_async_callback(app.close)
            if register:
                await app.register(URL, username, password)
            await app.login(URL, username, password)
            await app.create_device_keys(name, os.urandom(32))
            ctx = (await app.initialize_device()).context
            pins = (await app.initialize_trust(origin=ctx)).value.local_fingerprints
            return app, ctx, pins

        bob, password = "b" + uuid4().hex[:12], os.urandom(16).hex()
        alice = "a" + uuid4().hex[:12]
        a, ca, pa = await enroll("A1", alice, os.urandom(16).hex(), True)
        s, cs, ps = await enroll("B2", bob, password, True)
        t, ct, pt = await enroll("B3", bob, password, False)
        for app, ctx, name, peer, pins in ((a, ca, bob, cs, ps), (s, cs, alice, ca, pa),
                                            (s, cs, bob, ct, pt), (t, ct, bob, cs, ps)):
            inspect = (await app.inspect_device_trust(name, peer.device_id, origin=ctx)).value
            approved = await app.approve_device_trust(inspect.ticket, pins, origin=ctx, confirmed=True)
            assert approved.value.row.state == "trusted"
        assert (await s.change_backup_key(origin=cs, confirmed=True)).value.status == BackupStatus.KEY_CREATED
        for app, ctx in ((s, cs), (t, ct)):
            assert (await app.manage_archive(origin=ctx, action="create", secret=os.urandom(32),
                                             confirmed=True)).value == "enabled"
        for app in (a, s, t):
            assert (await app.start_messaging()).status is LifecycleStatus.CONNECTED

        await s.prepare_peer(alice, ca.device_id)
        sid = (await a.start_handshake(bob, cs.device_id)).session.session_id
        async with asyncio.timeout(25):
            for app in (a, s):
                while not any(x.session_id == sid and x.state == "active" for x in (await app.chat_updates()).value.sessions):
                    await asyncio.sleep(.05)
            marker = "p5-synthetic-marker-" + os.urandom(16).hex()
            await a.chat_send(local_id=str(uuid4()), session_id=sid, peer_user_id=cs.scope.account_id,
                              peer_device_id=cs.device_id, text=marker)
            while True:
                events = (await s.messaging_events()).events
                matched = [x for x in events if isinstance(x, PlaintextReceived) and x.plaintext == marker.encode()]
                if matched:
                    identifier = matched[0].unsigned_server_id
                    break
                await asyncio.sleep(.05)
        name = "snapshot.enc"
        assert (await s.create_backup(name, origin=cs)).value.status == BackupStatus.BACKED_UP
        with pytest.raises(AuthorizationRequiredError):
            await s.transfer("offer", origin=cs, dialog=str(uuid4()), backup=name, code="unapproved")
        with pytest.raises(AuthorizationRequiredError):
            await t.transfer("request", origin=ct, dialog=str(uuid4()), backup=name, confirmed=True,
                             peer=ca.device_id + "/" + str(uuid4()))
        assert (await t.local_content(identifier)).value.plaintext is None

        async def cancel_after_preview():
            dialog = str(uuid4())

            async def action(app, step, **kwargs):
                return (await app.transfer(step, dialog=dialog, origin=cs if app is s else ct, **kwargs)).value

            authority = await action(s, "enroll", peer=ct.device_id, backup=name, confirmed=True)
            request = await action(t, "request", peer=authority.code, backup=name, confirmed=True)
            challenge = await action(s, "offer", code=request.code, backup=name)
            decision = await action(t, "review", code=challenge.code)
            assert decision.review.history
            proof = await action(t, "confirm", review=decision.review, confirmed=True)
            check = await action(s, "review", code=proof.code)
            assert check.review == decision.review
            assert (await action(s, "confirm", review=check.review, confirmed=True)).stage == "sent"
            preview = await action(t, "receive")
            assert preview.stage == "restore" and preview.count == 1
            await action(s, "cancel")
            async with asyncio.timeout(5):
                while t._transfer.session is not None:
                    await asyncio.sleep(.01)
            with pytest.raises(AuthorizationRequiredError):
                await action(t, "restore", confirmed=True)

        await cancel_after_preview()
        assert (await t.local_content(identifier)).value.plaintext is None
        await via_tk(s, cs, t, ct, name)
        assert s._transfer.session is None and t._transfer.session is None
        assert (await t.local_content(identifier)).value.plaintext == marker.encode()
        for path in root.rglob("*"):
            if path.is_file():
                assert marker.encode() not in path.read_bytes()
        assert not (await t.chat_updates()).value.sessions


def test_desktop_transfer(vault_root):
    assert os.environ.get("SSL_CERT_FILE") == "/cert/relay.pem"
    display = subprocess.Popen(["Xvfb", ":99", "-screen", "0", "1280x900x24", "-nolisten", "tcp"])
    try:
        for _ in range(100):
            if subprocess.run(["xdpyinfo"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0:
                break
            time.sleep(.05)
        assert display.poll() is None
        asyncio.run(exercise(vault_root))
    finally:
        display.terminate()
        display.wait(timeout=10)
