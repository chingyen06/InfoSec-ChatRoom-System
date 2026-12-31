"""Generate persistent lab credentials inside its own named volume."""

import os
from pathlib import Path
import secrets
import stat

from client.container.desktop_tls import DesktopTLSError, initialize


ROOT = Path("/run/desktop-config")


def main():
    ROOT.mkdir(mode=0o750, exist_ok=True)
    os.chmod(ROOT, 0o750)
    for name, mode in (("postgres-password", 0o640), ("jwt-secret", 0o600)):
        path = ROOT / name
        try:
            descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
        except FileExistsError:
            info = path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or
                    stat.S_IMODE(info.st_mode) != mode or not 32 <= info.st_size <= 128):
                raise SystemExit("Desktop configuration is unavailable; preserve its volume")
        else:
            with os.fdopen(descriptor, "w", encoding="ascii") as handle:
                handle.write(secrets.token_urlsafe(48))
                handle.flush()
                os.fsync(handle.fileno())
    try:
        initialize()
    except (DesktopTLSError, OSError):
        raise SystemExit("Desktop TLS initialization failed; preserve the TLS volumes and inspect their certificates") from None


if __name__ == "__main__":
    main()
