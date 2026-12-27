"""Real Tk actions through the normal factory, genuine auth and disposable DB."""

import asyncio
import gc
import secrets
from unittest.mock import patch
from uuid import uuid4

from client.application.formal import formal_application
from client.application.safety import SafetyState
from client.config import ClientSettings
from client.ui.window import BrowserWindow
from client.ui.worker import AsyncWorker
from tests.device.backend_auth import run_backend


async def exercise(endpoint, server_id, root):
    import tkinter as tk
    url = f"http://{endpoint}"
    app = formal_application(ClientSettings.from_env({}, rest_url=url, data_dir=str(root)), server_id=server_id)
    desktop = tk.Tk()  # Missing display fails this explicitly requested acceptance.
    desktop.withdraw()
    desktop.attributes("-alpha", 0.0)
    errors = []
    desktop.report_callback_exception = lambda *error: errors.append(error)
    worker = AsyncWorker(lambda: app)
    window = BrowserWindow(desktop, worker, url)
    desktop.deiconify()

    async def pump(condition):
        while not condition():
            desktop.update()
            assert not errors, "Tk callback failed"
            await asyncio.sleep(.01)
        desktop.update()

    try:
        username, password, secret = "u" + uuid4().hex[:12], secrets.token_hex(16), secrets.token_hex(24)
        window.username.set(username)
        window.password.set(password)
        window.register_button.invoke()
        await pump(lambda: "註冊成功" in window.status.get())
        window.password.set(password)
        window.login_button.invoke()
        await pump(lambda: window.session is not None and window._safety is not None)
        assert window.session.trust_required
        assert window.connect_button.instate(("disabled",))
        window.device_keys_button.invoke()
        await pump(lambda: window._device_keys_dialog is not None and not window._device_keys_dialog.busy)
        dialog = window._device_keys_dialog
        dialog.secret.set(secret)
        dialog.unlock_button.invoke()
        await pump(lambda: not dialog.busy)
        dialog.secret.set(secret)
        dialog.confirm.set(secret)
        with patch("client.ui.device_keys_window.messagebox.askokcancel", return_value=True):
            dialog.create_button.invoke()
        await pump(lambda: not dialog.busy)
        assert dialog.secret.get() == dialog.confirm.get() == ""
        dialog.initialize_button.invoke()
        await pump(lambda: window.session.context.device_id is not None and window._safety is not None
                   and window._safety.state is SafetyState.READY)
        assert window.backup_button.instate(("disabled",))
        window.connect_button.invoke()
        await pump(lambda: window._chat_connected and window._safety.state is SafetyState.CONNECTED)
        previous = app._messaging._run
        assert window._safety.state is SafetyState.CONNECTED
        assert window.handshake_button.instate(("disabled",))
        window.logout_button.invoke()
        await pump(lambda: window.session is None and app._auth.current_session is None
                   and app._device_integrations._bundle is None)
        assert not previous.alive and not previous.plaintext
        assert window.chat.text == {} and window.message_input.get("1.0", "end-1c") == ""
    finally:
        window.close()
        assert await asyncio.to_thread(worker.join, 10)
        assert app._closed and not errors
        dialog = window = desktop = worker = app = None
        gc.collect()


def test_real_backend_formal_tk_registration_keys_authentication_and_logout(tmp_path):
    run_backend(tmp_path, exercise)
