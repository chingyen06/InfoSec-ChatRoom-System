"""Verify desktop settings and HTTPS before starting the virtual desktop."""

import asyncio
import os
import ssl
import sys

from client.config import ClientSettings, ConfigurationError
from client.integrations.device_runtime import validate_server_id
from client.transport.http_client import HttpClient, HttpClientError


async def check():
    settings = ClientSettings.from_env()
    validate_server_id(os.environ.get("CHAT_CLIENT_SERVER_ID", "infosec-chatroom"))
    if not settings.rest_url.startswith("https://") or not settings.ws_url.startswith("wss://"):
        raise ConfigurationError("Desktop Backend requires HTTPS and WSS")
    # Validate the explicit trust bundle before the transport attempts any I/O.
    ssl.create_default_context(cafile=os.environ["SSL_CERT_FILE"])
    await HttpClient(settings).request("GET", "/health/db")


def main():
    try:
        asyncio.run(check())
    except (ConfigurationError, HttpClientError, OSError, ValueError, KeyError):
        print("Desktop TLS preflight failed: check HTTPS/WSS URLs, trusted CA and Backend health.", file=sys.stderr)
        return 2
    print("Desktop HTTPS verified. Legacy HTTP keys, trust and history are preserved; they are not migrated.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
