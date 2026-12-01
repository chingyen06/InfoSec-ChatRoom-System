"""Stable server/account identity for local client data."""

from __future__ import annotations

import uuid
from dataclasses import dataclass
from urllib.parse import urlsplit, urlunsplit


class AccountScopeError(ValueError):
    """Invalid local account scope or message ownership; no input values included."""


def normalize_uuid(value: str | uuid.UUID) -> str:
    """Return a canonical UUID without including rejected input in errors."""
    if isinstance(value, uuid.UUID):
        return str(value)
    if not isinstance(value, str):
        raise ValueError("Identifier must be a UUID")
    try:
        return str(uuid.UUID(value))
    except ValueError:
        raise ValueError("Identifier must be a UUID") from None


def _server_url(value: str) -> str:
    try:
        if not isinstance(value, str) or any(char.isspace() or ord(char) < 32 for char in value):
            raise ValueError
        parts = urlsplit(value)
        if (
            parts.scheme not in {"http", "https"}
            or not parts.hostname
            or parts.username is not None
            or parts.password is not None
            or any(char in value for char in ("?", "#", "\\", "\x7f"))
        ):
            raise ValueError
        port = parts.port
        host = parts.hostname
        authority = f"[{host}]" if ":" in host else host
        if port is not None and port != {"http": 80, "https": 443}[parts.scheme]:
            authority += f":{port}"
        return urlunsplit((parts.scheme, authority, parts.path.rstrip("/"), "", ""))
    except ValueError:
        raise AccountScopeError("Server must be an absolute HTTP URL without credentials, query or fragment") from None


@dataclass(frozen=True)
class AccountScope:
    """Local context, supplied by the caller rather than by message metadata."""

    server_url: str
    account_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "server_url", _server_url(self.server_url))
        try:
            account_id = normalize_uuid(self.account_id)
        except ValueError:
            raise AccountScopeError("Account identifier must be a UUID") from None
        object.__setattr__(self, "account_id", account_id)
