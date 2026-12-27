"""Client-only settings; do not load the server's .env file."""

from __future__ import annotations

import os
import math
import sys
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

LOG_LEVELS = frozenset({"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"})


class ConfigurationError(ValueError):
    """Invalid configuration, with a message that excludes supplied values."""


def _endpoint(value: str, name: str, schemes: set[str], *, base: bool = False) -> str:
    error = f"{name} must be an absolute {'/'.join(sorted(schemes))} URL without credentials, query or fragment"
    try:
        if not value or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError
        parts = urlsplit(value)
        if (
            parts.scheme not in schemes
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or "?" in value
            or "#" in value
        ):
            raise ValueError
        # Accessing port validates both its syntax and its range.
        _ = parts.port
    except ValueError:
        raise ConfigurationError(error) from None
    path = parts.path.rstrip("/") if base else parts.path
    return urlunsplit((parts.scheme, parts.netloc, path, "", ""))


def _default_data_dir(environ: Mapping[str, str]) -> Path:
    if sys.platform == "win32":
        root = Path(environ.get("LOCALAPPDATA") or Path.home() / "AppData" / "Local")
        return root / "InfoSec-ChatRoom-System" / "client"
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "InfoSec-ChatRoom-System" / "client"
    root = Path(environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    return root / "infosec-chatroom" / "client"


@dataclass(frozen=True, repr=False)
class ClientSettings:
    rest_url: str
    ws_url: str
    data_dir: Path
    log_level: str = "INFO"
    device_setup_timeout: float | None = None

    def __post_init__(self) -> None:
        try:
            valid_setup = (self.device_setup_timeout is None or
                type(self.device_setup_timeout) in (int, float) and math.isfinite(self.device_setup_timeout)
                and 0 < self.device_setup_timeout <= 300)
        except OverflowError:
            valid_setup = False
        if not valid_setup:
            raise ConfigurationError("Device connection setup limit is invalid")
        object.__setattr__(self, "rest_url", _endpoint(self.rest_url, "REST URL", {"http", "https"}, base=True))
        object.__setattr__(self, "ws_url", _endpoint(self.ws_url, "WebSocket URL", {"ws", "wss"}))
        level = self.log_level.upper()
        if level not in LOG_LEVELS:
            raise ConfigurationError("Log level must be DEBUG, INFO, WARNING, ERROR or CRITICAL")
        object.__setattr__(self, "log_level", level)
        try:
            if not str(self.data_dir).strip() or "\x00" in str(self.data_dir):
                raise ValueError
            path = Path(self.data_dir).expanduser().resolve()
        except (ValueError, OSError, RuntimeError):
            raise ConfigurationError("Data directory must be a valid local path") from None
        object.__setattr__(self, "data_dir", path)

    @classmethod
    def from_env(
        cls,
        environ: Mapping[str, str] | None = None,
        *,
        rest_url: str | None = None,
        ws_url: str | None = None,
        data_dir: str | None = None,
        log_level: str | None = None,
    ) -> ClientSettings:
        """Explicit arguments override client environment variables, then defaults."""
        env = os.environ if environ is None else environ
        rest = _endpoint(
            rest_url if rest_url is not None else env.get("CHAT_CLIENT_REST_URL", "http://localhost:8000"),
            "REST URL",
            {"http", "https"},
            base=True,
        )
        websocket = ws_url if ws_url is not None else env.get("CHAT_CLIENT_WS_URL")
        if websocket is None:
            parts = urlsplit(rest)
            websocket = urlunsplit((
                "wss" if parts.scheme == "https" else "ws",
                parts.netloc,
                parts.path + "/ws",
                "",
                "",
            ))
        directory = data_dir if data_dir is not None else env.get("CHAT_CLIENT_DATA_DIR")
        # Check before Path(), which turns an empty string into the current directory.
        if directory is not None and not directory.strip():
            raise ConfigurationError("Data directory must not be empty")
        return cls(
            rest_url=rest,
            ws_url=websocket,
            data_dir=Path(directory) if directory is not None else _default_data_dir(env),
            log_level=log_level if log_level is not None else env.get("CHAT_CLIENT_LOG_LEVEL", "INFO"),
        )
