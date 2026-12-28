"""Real browser -> noVNC input -> Tk -> formal SDK -> isolated Backend."""

import asyncio
from contextlib import suppress
import hashlib
import json
from pathlib import Path
import secrets
import time

from playwright.async_api import async_playwright, Error as BrowserError


EVIDENCE = Path("/evidence")
STEPS = []
CURRENT = "launch"
ACTION = ""

async def viewer_proxy(reader, writer, host):
    """Loopback-only test viewer, matching the real browser's localhost origin."""
    remote = None
    tasks = []
    try:
        incoming, remote = await asyncio.open_connection(host, 6080)
        async def copy(source, target):
            while data := await source.read(65536):
                target.write(data)
                await target.drain()
        tasks = [asyncio.create_task(copy(reader, remote)), asyncio.create_task(copy(incoming, writer))]
        await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    except (ConnectionError, OSError):
        pass
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        for stream in (writer, remote):
            if stream:
                stream.close()
                with suppress(ConnectionError, OSError):
                    await stream.wait_closed()


def passed(name):
    STEPS.append(name)
    print(json.dumps({"passed": name}), flush=True)


class Desktop:
    def __init__(self, name, page):
        self.name, self.page = name, page
        self.path = Path("/observations") / name / "desktop-observation.json"
        self.username = name + secrets.token_hex(5)
        self.password, self.secret = secrets.token_hex(16), secrets.token_hex(24)
        self.fingerprints = None
        self.device = None
        self.last_input = 0

    def state(self):
        try:
            value = json.loads(self.path.read_text())
            return value if time.time() - value["time"] < 4 else {}
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    async def wait(self, predicate, timeout=45):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            value = self.state()
            if value and value["time"] > self.last_input + .2 and predicate(value):
                return value
            await asyncio.sleep(.15)
        raise AssertionError(self.name + ": " + CURRENT)

    async def open(self):
        global ACTION
        ACTION = self.name + ".open"
        for attempt in range(6):
            try:
                port = 16082 if self.name == "alice" else 16083
                await self.page.goto(f"http://localhost:{port}/vnc.html?autoconnect=true&resize=scale&reconnect=true&reconnect_delay=500")
                await self.page.locator("canvas").wait_for(state="visible", timeout=4000)
                await self.page.wait_for_function("document.querySelector('canvas').width >= 900", timeout=4000)
                break
            except BrowserError:
                if attempt == 5:
                    raise
                await asyncio.sleep(.5)
        await self.wait(lambda value: value["controls"]["username"]["visible"])

    async def click_rect(self, rect):
        assert rect["visible"] and rect["enabled"]
        canvas = self.page.locator("canvas")
        box = await canvas.bounding_box()
        dimensions = await canvas.evaluate("(c) => [c.width,c.height]")
        with (EVIDENCE/"actions.jsonl").open("a") as handle:
            handle.write(json.dumps({"desktop": self.name, "action": ACTION, "rect": rect,
                                     "canvas_box": box, "dimensions": dimensions}) + "\n")
        await self.page.mouse.click(box["x"]+(rect["x"]+rect["w"]/2)*box["width"]/dimensions[0],
                                    box["y"]+(rect["y"]+rect["h"]/2)*box["height"]/dimensions[1])
        self.last_input = time.time()
        await asyncio.sleep(.12)

    async def click(self, key, dialog=None):
        global ACTION
        ACTION = self.name + ".click." + str(dialog) + "." + key
        def location(value):
            return value.get("dialogs", {}).get(dialog, {}).get("controls", {}).get(key) if dialog else value["controls"].get(key)
        value = await self.wait(lambda value: bool(location(value)) and location(value)["visible"] and location(value)["enabled"])
        await self.click_rect(location(value))

    async def button(self, label):
        global ACTION
        ACTION = self.name + ".button." + label
        value = await self.wait(lambda value: label in value["buttons"] and value["buttons"][label]["enabled"])
        await self.click_rect(value["buttons"][label])

    async def tab(self, label):
        global ACTION
        ACTION = self.name + ".tab." + label
        value = await self.wait(lambda value: label in value["tabs"])
        await self.click_rect(value["tabs"][label])

    async def fill_rect(self, rect, text):
        await self.click_rect(rect)
        await self.page.keyboard.press("Home")
        await self.page.keyboard.press("Shift+End")
        await self.page.keyboard.press("Backspace")
        await self.page.keyboard.type(text, delay=2)
        self.last_input = time.time()

    async def fill(self, key, text, dialog=None, index=None):
        global ACTION
        ACTION = self.name + ".fill." + str(dialog) + "." + str(index if dialog else key)
        value = await self.wait(lambda value: bool(value.get("dialogs", {}).get(dialog)) if dialog else
                                value["controls"].get(key, {}).get("visible", False))
        rect = value["dialogs"][dialog]["entries"][index] if dialog else value["controls"][key]
        await self.fill_rect(rect, text)

    async def confirm(self):
        global ACTION
        ACTION = self.name + ".confirm"
        await self.wait(lambda value: any(value["buttons"].get(label, {}).get("visible") and
                        value["buttons"][label]["w"] > 20 for label in ("OK", "確定")))
        await asyncio.sleep(.3)
        value = self.state()
        await self.click_rect(value["buttons"].get("OK") or value["buttons"]["確定"])

    async def login(self, *, create=False):
        await self.fill("username", self.username)
        await self.fill("password", self.password)
        if create:
            await self.click("register_button")
            await self.wait(lambda value: "註冊成功" in value["status"])
            await self.fill("password", self.password)
        await self.click("login_button")
        await self.wait(lambda value: value["username"] == self.username and value["safety"] is not None)
        assert not self.state()["connected"] and not self.state()["sessions"]

    async def initialize(self, *, create=False):
        await self.tab("我的裝置")
        await self.click("device_keys_button")
        await self.wait(lambda value: value["dialogs"].get("keys") and not value["dialogs"]["keys"]["busy"])
        await self.fill(None, self.secret, "keys", 1)
        await self.click("unlock_button", "keys")
        await self.wait(lambda value: not value["dialogs"]["keys"]["busy"] and
                        value["dialogs"]["keys"]["state"] in (("missing",) if create else ("unlocked", "unbound")))
        if create:
            assert self.state()["dialogs"]["keys"]["state"] == "missing"
            await self.fill(None, self.secret, "keys", 1)
            await self.fill(None, self.secret, "keys", 2)
            await self.click("create_button", "keys")
            await self.confirm()
            await self.wait(lambda value: not value["dialogs"]["keys"]["busy"] and
                             value["dialogs"]["keys"]["state"] == "created")
        await self.click("initialize_button", "keys")
        value = await self.wait(lambda value: value["device"] is not None and value["safety"] == "ready")
        if self.device:
            assert value["device"] == self.device
        self.device = value["device"]

    async def local_evidence(self):
        await self.check_device_info()
        await self.click("own_trust_button")
        await self.wait(lambda value: value["dialogs"].get("trust") and not value["dialogs"]["trust"]["busy"])
        await self.click("initialize_button", "trust")
        await self.confirm()
        value = await self.wait(lambda value: len(value["dialogs"]["trust"]["local_fingerprints"]) == 2
                                and value["dialogs"]["trust"]["state"] == "ready")
        assert all(not entry["visible"] for entry in value["dialogs"]["trust"]["entries"])
        assert not value["dialogs"]["trust"]["controls"]["approve_button"]["visible"]
        self.fingerprints = value["dialogs"]["trust"]["local_fingerprints"]
        await self.click_rect(value["dialogs"]["trust"]["local_copy_rect"])
        await self.page.keyboard.press("Control+A")
        expected = f"X25519:  {self.fingerprints[0]}\nEd25519: {self.fingerprints[1]}"
        for _ in range(2):
            await self.page.evaluate("() => navigator.clipboard.writeText('before-copy')")
            await self.page.keyboard.press("Control+C")
            await self.wait_clipboard(expected)
            await self.page.wait_for_function("() => !document.getElementById('m2-text-open').disabled")
        await self.button("關閉")
        await self.wait(lambda value: not value["dialogs"])

    async def connect(self):
        await self.click("connect_button")
        await self.wait(lambda value: value["connected"] and value["safety"] == "connected" and value["runtime"])

    async def check_device_info(self, peer=None):
        device = peer.device if peer else self.device
        rows = "rows" if peer else "own_rows"
        value = await self.wait(lambda value: device in value[rows])
        connected, active = value["connected"], set(value["active_sessions"])
        await self.click_rect(value[rows][device])
        await self.page.keyboard.press("Enter")
        value = await self.wait(lambda value: bool(value["dialogs"].get("device_info")))
        info = value["dialogs"]["device_info"]
        assert info["local_id"] == self.device and info["selected_id"] == device
        for field, expected in zip(info["entries"], (self.device, device)):
            await self.click_rect(field)
            await self.page.evaluate("() => navigator.clipboard.writeText('before-device-id-copy')")
            await self.page.keyboard.press("Control+A")
            await self.page.keyboard.press("Control+C")
            await self.wait_clipboard(expected)
            await self.page.wait_for_function("() => !document.getElementById('m2-text-open').disabled")
        await self.click_rect(info["close"])
        value = await self.wait(lambda value: not value["dialogs"].get("device_info"))
        assert value["device"] == self.device and value["connected"] == connected
        assert set(value["active_sessions"]) == active

    async def select(self, peer):
        await self.tab("對方裝置")
        await self.fill("peer_entry", peer.username)
        await self.button("查找")
        value = await self.wait(lambda value: peer.device in value["rows"])
        await self.click_rect(value["rows"][peer.device])
        await self.click("open_button")
        await self.wait(lambda value: value["selected_peer"] is not None)

    async def approve(self, peer):
        await self.click("peer_trust_button")
        await self.wait(lambda value: value["dialogs"].get("trust") and
                        value["dialogs"]["trust"]["peer_state"] == "unverified" and not value["dialogs"]["trust"]["busy"])
        await self.fill(None, peer.fingerprints[0], "trust", 0)
        await self.fill(None, peer.fingerprints[1], "trust", 1)
        await self.click("check", "trust")
        await self.click("approve_button", "trust")
        await self.wait(lambda value: value["dialogs"]["trust"]["peer_state"] == "trusted" and not value["dialogs"]["trust"]["busy"])
        await self.button("關閉")
        await self.wait(lambda value: not value["dialogs"])
        await self.connect()
        await self.wait(lambda value: value["trusted"].get(peer.device) == "trusted")

    async def prepare(self):
        await self.click("prepare_button")
        await self.wait(lambda value: "已核對信任並準備接收" in value["status"])

    async def wait_clipboard(self, expected):
        deadline = time.monotonic() + 24
        while time.monotonic() < deadline:
            if await self.page.evaluate("() => navigator.clipboard.readText()") == expected:
                return
            await asyncio.sleep(.1)
        toast = await self.page.locator('#m2-clipboard-status').text_content()
        raise AssertionError(self.name + ': clipboard shortcut did not complete; ' + toast)

    async def send(self, recipient, text, *, native_input=None):
        previous = set(self.state()["outbox_states"])
        if native_input == "shortcut":
            await self.click("message_input")
            await self.page.evaluate("value => navigator.clipboard.writeText(value)", text.replace("\n", "\r\n"))
            await self.page.keyboard.press("Control+V")
            digest = hashlib.sha256(text.encode()).hexdigest()
            self.last_input = time.time()
            await self.wait(lambda value: value["message_input_hash"] == digest)
            await self.page.wait_for_function("() => document.getElementById('m2-clipboard-status').textContent.includes('已貼上')")
            assert set(self.state()["outbox_states"]) == previous
            await self.page.keyboard.press("Control+A")
            await self.page.keyboard.press("Control+C")
            await self.wait_clipboard(text)
            await self.page.wait_for_function("() => !document.getElementById('m2-text-open').disabled")
        elif native_input:
            await self.click("message_input")
            await self.page.locator("#m2-text-open").click()
            field = self.page.locator("#m2-text-value")
            await field.focus()
            if native_input == "paste":
                await self.page.evaluate("value => navigator.clipboard.writeText(value)", text)
                await field.press("Control+V")
            else:
                cdp = await self.page.context.new_cdp_session(self.page)
                await cdp.send("Input.imeSetComposition", {"text": text, "selectionStart": len(text), "selectionEnd": len(text)})
                assert await self.page.locator("#m2-text-apply").is_disabled()
                await cdp.send("Input.insertText", {"text": text})
                await cdp.detach()
            await self.page.wait_for_function("value => document.getElementById('m2-text-value').value === value", arg=text)
            await self.page.screenshot(path=str(EVIDENCE/(self.name+"-native-chinese-input.png")))
            await self.page.locator("#m2-text-apply").click()
            await self.page.locator("#m2-text-dialog").wait_for(state="hidden")
            assert await field.input_value() == ""
            self.last_input = time.time()
            digest = hashlib.sha256(text.encode()).hexdigest()
            await self.wait(lambda value: value["message_input_hash"] == digest)
            assert set(self.state()["outbox_states"]) == previous
        else:
            await self.fill("message_input", text)
        await self.click("send_button")
        digest = hashlib.sha256(text.encode()).hexdigest()
        await recipient.wait(lambda value: digest in value["text_hashes"])
        await recipient.tab("訊息")
        preview = hashlib.sha256(text.replace("\n", " ")[:90].encode()).hexdigest()
        await recipient.wait(lambda value: preview in value["history_preview_hashes"] and bool(value["history_rows"]))
        await self.wait(lambda value: any(key not in previous and state == "stored"
                                         for key, state in value["outbox_states"].items()))


async def main():
    global CURRENT
    EVIDENCE.mkdir(exist_ok=True)
    viewers = []
    for host, port in (("alice", 16082), ("bob", 16083)):
        async def accept(reader, writer, name=host):
            await viewer_proxy(reader, writer, name)
        viewers.append(await asyncio.start_server(accept, "127.0.0.1", port))
    async with async_playwright() as toolkit:
        browser = await toolkit.chromium.launch()
        contexts = [await browser.new_context(viewport={"width": 1400, "height": 1020},
                    permissions=["clipboard-read", "clipboard-write"]) for _ in range(2)]
        a, b = [Desktop(name, await context.new_page()) for name, context in zip(("alice", "bob"), contexts)]

        async def reopen_browser():
            nonlocal browser
            # Discard the old viewers after the real desktop containers restart.
            await browser.close()
            browser = await toolkit.chromium.launch()
            for actor in (a, b):
                context = await browser.new_context(viewport={"width": 1400, "height": 1020},
                    permissions=["clipboard-read", "clipboard-write"])
                actor.page = await context.new_page()

        try:
            async with asyncio.timeout(600):
                CURRENT = "registration-keys-initialization"
                for actor in (a, b):
                    await actor.open()
                    await actor.login(create=True)
                    await actor.initialize(create=True)
                    await actor.local_evidence()
                    await actor.connect()
                assert a.device != b.device and a.state()["instance"] != b.state()["instance"]
                passed("independent_registration_keys_initialization_authentication")
                passed("local_fingerprints_hide_peer_approval_inputs")
                CURRENT = "manual-independent-fingerprints"
                for actor, peer in ((a, b), (b, a)):
                    await actor.select(peer)
                    assert not actor.state()["controls"]["prepare_button"]["enabled"]
                    await actor.approve(peer)
                passed("manual_double_fingerprint_approval_no_automatic_trust")
                CURRENT = "bidirectional-ui-messaging"
                await a.prepare()
                await b.prepare()
                CURRENT = "offline-device-error-and-reconnect"
                await b.click("stop_button")
                await b.wait(lambda value: not value["connected"])
                await a.click("handshake_button")
                await a.wait(lambda value: "device_offline" in value["transport_notice"])
                assert not a.state()["active_sessions"] and not a.state()["controls"]["send_button"]["enabled"]
                await b.connect()
                await a.prepare()
                await b.prepare()
                await a.click("handshake_button")
                await a.wait(lambda value: bool(value["active_sessions"]))
                await b.wait(lambda value: bool(value["active_sessions"]))
                assert "device_offline" in a.state()["transport_notice"]
                passed("device_offline_error_visible_and_reconnect_recovers")
                await a.check_device_info(b)
                await b.check_device_info(a)
                passed("public_device_ids_copy_without_interrupting_sessions")
                CURRENT = "bidirectional-ui-messaging"
                old_sessions = set(a.state()["sessions"])
                assert old_sessions & set(b.state()["sessions"])
                await a.send(b, "Alice to Bob through real noVNC")
                await b.send(a, "Bob to Alice through real noVNC")
                await a.tab("訊息")
                await b.tab("訊息")
                await a.page.screenshot(path=str(EVIDENCE/"alice-messages.png"))
                await b.page.screenshot(path=str(EVIDENCE/"bob-messages.png"))
                passed("two_browser_contexts_bidirectional_ciphertext_messaging")
                CURRENT = "browser-native-chinese-input"
                await a.send(b, "你好，這是中文貼上。\n第二行也能收到。", native_input="paste")
                await b.send(a, "注音選字完成後再送出。", native_input="ime")
                passed("native_clipboard_and_ime_bidirectional_chinese_messages")
                CURRENT = "native-window-copy-paste-shortcuts"
                await a.send(b, "直接 Ctrl+V 中文貼上\n第二行與空白。", native_input="shortcut")
                await b.send(a, "Ctrl+C 複製後，中文回覆也能貼上。", native_input="shortcut")
                passed("window_ctrl_c_ctrl_v_unicode_and_readonly_fingerprints")
                old_instances = (a.state()["instance"], b.state()["instance"])
                (EVIDENCE/"restart.ready").touch()
                CURRENT = "restart-and-new-authentication"
                while not (EVIDENCE/"restart.complete").exists():
                    await asyncio.sleep(.2)
                await reopen_browser()
                for actor, old_instance in zip((a, b), old_instances):
                    await actor.wait(lambda value: value["instance"] != old_instance and value["username"] is None, timeout=120)
                    await actor.open()
                    await actor.login()
                    await actor.initialize()
                    await actor.connect()
                passed("container_restart_original_device_id_explicit_unlock_reauthentication")
                for actor, peer in ((a, b), (b, a)):
                    await actor.select(peer)
                    await actor.wait(lambda value: value["trusted"].get(peer.device) == "trusted")
                    assert not actor.state()["sessions"] and not actor.state()["text_hashes"]
                    value = await actor.wait(lambda value: bool(value["history_rows"]))
                    await actor.click_rect(next(iter(value["history_rows"].values())))
                    await actor.wait(lambda value: value["details_missing_keys"])
                passed("persistent_trust_ciphertext_history_missing_old_session_keys")
                await a.prepare()
                await b.prepare()
                await a.click("handshake_button")
                await a.wait(lambda value: bool(value["sessions"]) and not old_sessions.intersection(value["sessions"]))
                await b.wait(lambda value: bool(value["sessions"]) and not old_sessions.intersection(value["sessions"]))
                await a.send(b, "New session after restart")
                await b.send(a, "Reply after restart")
                passed("new_session_bidirectional_messaging_after_restart")
                CURRENT = "local-device-revocation"
                await a.tab("我的裝置")
                await a.click("own_trust_button")
                await a.click("local_revoke_button", "trust")
                await a.wait(lambda value: value["dialogs"].get("revocation") and not value["dialogs"]["revocation"]["busy"])
                await a.click("server_check", "revocation")
                await a.click("confirm_check", "revocation")
                await a.click("revoke_button", "revocation")
                await a.confirm()
                # Backend revocation can end this LoginSession before the dialog's
                # completion reply arrives. Persistent key revocation is still
                # required and checked after an actual container restart below.
                await a.wait(lambda value: (value["username"] is None and not value["connected"])
                             or (value["dialogs"].get("revocation", {}).get("accepted")
                                 and value["dialogs"]["revocation"]["keys"] and value["safety"] == "revoked"))
                assert not a.state()["controls"]["connect_button"]["enabled"]
                assert not a.state()["controls"]["send_button"]["enabled"]
                passed("confirmed_local_and_backend_revocation_blocks_ui_traffic")
                revoked_instance = a.state()["instance"]
                (EVIDENCE/"revoked-restart.ready").touch()
                while not (EVIDENCE/"revoked-restart.complete").exists():
                    await asyncio.sleep(.2)
                await reopen_browser()
                await a.wait(lambda value: value["instance"] != revoked_instance and value["username"] is None, timeout=120)
                await a.open()
                await a.login()
                await a.tab("我的裝置")
                await a.click("device_keys_button")
                await a.wait(lambda value: value["dialogs"].get("keys") and value["dialogs"]["keys"]["state"] == "revoked")
                assert not a.state()["dialogs"]["keys"]["controls"]["unlock_button"]["enabled"]
                assert not a.state()["controls"]["connect_button"]["enabled"]
                assert b.state()["safety"] == "connected"
                await a.page.screenshot(path=str(EVIDENCE/"alice-revoked.png"))
                passed("revocation_persists_after_restart_other_device_stays_connected")
                (EVIDENCE/"result.json").write_text(json.dumps({"passed": STEPS, "failed": 0, "browser": browser.version,
                    "device_ids": [a.device, b.device]}, indent=2))
        except BaseException as error:
            for actor in (a, b):
                await actor.page.screenshot(path=str(EVIDENCE/(actor.name+"-failure.png")))
            (EVIDENCE/"failure.json").write_text(json.dumps({"stage": CURRENT, "action": ACTION, "error": type(error).__name__, "detail": str(error), "passed": STEPS}))
            print(json.dumps({"failed_stage": CURRENT, "action": ACTION, "error": type(error).__name__}), flush=True)
            return 1
        finally:
            await browser.close()
            for viewer in viewers:
                viewer.close()
                await viewer.wait_closed()
    return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
