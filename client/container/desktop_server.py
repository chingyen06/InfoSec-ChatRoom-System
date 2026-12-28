"""Read only the lab's generated credentials, then launch the unchanged Server."""

import os

from client.container.desktop_config import ROOT
from client.container.desktop_tls import CERTIFICATE, PRIVATE_KEY, PRIVATE_ROOT, DesktopTLSError, validate


def main():
    try:
        validate()
    except (DesktopTLSError, OSError):
        raise SystemExit("Desktop TLS validation failed; preserve the TLS volumes") from None
    for variable, name in (("POSTGRES_PASSWORD", "postgres-password"), ("JWT_SECRET", "jwt-secret")):
        value = (ROOT / name).read_text(encoding="ascii")
        if not 32 <= len(value) <= 128 or not value.isascii():
            raise SystemExit("Desktop credentials are unavailable")
        os.environ[variable] = value
    os.execvp("python", ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0",
                         "--port", "8000", "--log-level", "warning", "--no-access-log",
                         "--ssl-certfile", str(PRIVATE_ROOT / CERTIFICATE),
                         "--ssl-keyfile", str(PRIVATE_ROOT / PRIVATE_KEY)])


if __name__ == "__main__":
    main()
