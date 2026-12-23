"""Read only the lab's generated credentials, then launch the unchanged Server."""

import os

from client.container.desktop_config import ROOT


def main():
    for variable, name in (("POSTGRES_PASSWORD", "postgres-password"), ("JWT_SECRET", "jwt-secret")):
        value = (ROOT / name).read_text(encoding="ascii")
        if not 32 <= len(value) <= 128 or not value.isascii():
            raise SystemExit("Desktop credentials are unavailable")
        os.environ[variable] = value
    os.execvp("python", ["python", "-m", "uvicorn", "app.main:app", "--host", "0.0.0.0",
                         "--port", "8000", "--log-level", "warning", "--no-access-log"])


if __name__ == "__main__":
    main()
