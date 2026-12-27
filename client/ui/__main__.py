"""Independent UI entry point; the original client bootstrap stays unchanged."""

import argparse
import os
import sys
import tempfile
from contextlib import ExitStack

from client.application.browser_demo import DEMO_SERVER, demo_application
from client.application.formal import formal_application
from client.config import ClientSettings, ConfigurationError
from client.integrations.device_runtime import validate_server_id
from client.ui.worker import AsyncWorker


def main(argv=None):
    parser = argparse.ArgumentParser(description="InfoSec Chat login and local history browser")
    parser.add_argument("--rest-url", help="REST base URL")
    parser.add_argument("--server-id", help="Expected device-auth server ID for the configured REST endpoint")
    parser.add_argument("--check-config", action="store_true", help="Validate configuration without opening the UI")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--demo", action="store_true", help="Offline demo: alice / demo1234; isolated temporary data")
    modes.add_argument("--data-dir", help="Local data directory")
    args = parser.parse_args(argv)
    if args.demo and (args.rest_url is not None or args.server_id is not None):
        parser.error("--demo uses its own offline server")
    try:
        settings = (ClientSettings.from_env({}, rest_url=DEMO_SERVER) if args.demo else
                    ClientSettings.from_env(rest_url=args.rest_url, data_dir=args.data_dir))
        server_id = None if args.demo else validate_server_id(
            args.server_id if args.server_id is not None else os.environ.get("CHAT_CLIENT_SERVER_ID", "infosec-chatroom"))
    except ConfigurationError:
        print("Client configuration is invalid.", file=sys.stderr)
        return 2
    if args.check_config:
        print("Client UI configuration is valid.")
        return 0
    try:
        import tkinter as tk
        from client.ui.window import BrowserWindow
    except ImportError:
        print("Tkinter is required to open the client UI.", file=sys.stderr)
        return 1
    with ExitStack() as stack:
        if args.demo:
            directory = stack.enter_context(tempfile.TemporaryDirectory(prefix="infosec-ui-demo-"))
            factory = lambda: demo_application(directory)
        else:
            factory = lambda: formal_application(settings, server_id=server_id)
        try:
            root = tk.Tk()
        except tk.TclError:
            print("The client UI could not open a display.", file=sys.stderr)
            return 1
        worker = None
        shutdown_ok = True
        try:
            worker = AsyncWorker(factory)
            BrowserWindow(root, worker, DEMO_SERVER if args.demo else settings.rest_url, demo=args.demo)
            root.mainloop()
        finally:
            if worker is not None:
                worker.close()
                shutdown_ok = worker.join()
            try:
                root.destroy()
            except tk.TclError:
                pass
        if not shutdown_ok:
            print("Client resources have not finished closing.", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
