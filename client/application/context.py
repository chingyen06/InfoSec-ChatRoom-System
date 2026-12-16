"""In-memory login context, separate from cryptographic Session state."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from client.domain.context import AccountScope, normalize_uuid


class ApplicationContractError(ValueError):
    """Invalid application data; messages exclude supplied credentials or values."""


@dataclass(frozen=True, slots=True)
class ContextStamp:
    """Credential-free origin of a background operation or application event."""

    scope: AccountScope
    login_id: str
    device_id: str | None = None

    def __post_init__(self) -> None:
        if type(self.scope) is not AccountScope:
            raise ApplicationContractError("Context requires an AccountScope")
        try:
            object.__setattr__(self, "login_id", normalize_uuid(self.login_id))
            if self.device_id is not None:
                object.__setattr__(self, "device_id", normalize_uuid(self.device_id))
        except ValueError:
            raise ApplicationContractError("Login and device identifiers must be UUIDs") from None


@dataclass(frozen=True, slots=True, repr=False)
class LoginContext:
    """Opaque login credentials plus an operation origin, held only in memory.

    Create a fresh instance for each login, even to the same account. login_id
    identifies that local login generation; it is not a Crypto session_id.
    Forward only stamp to events. Do not serialize or persist this context.
    Token verification and expiry handling belong to the authentication service.
    """

    scope: AccountScope
    access_token: str = field(repr=False)
    login_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    device_id: str | None = None

    def __post_init__(self) -> None:
        if (
            type(self.access_token) is not str
            or not self.access_token
            or any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in self.access_token)
        ):
            raise ApplicationContractError("Access token must be a nonempty credential without whitespace or controls")
        stamp = ContextStamp(self.scope, self.login_id, self.device_id)
        object.__setattr__(self, "login_id", stamp.login_id)
        object.__setattr__(self, "device_id", stamp.device_id)

    @property
    def stamp(self) -> ContextStamp:
        return ContextStamp(self.scope, self.login_id, self.device_id)

    def accepts(self, origin: ContextStamp) -> bool:
        """Check an event origin before applying its result to the active login."""
        return type(origin) is ContextStamp and origin == self.stamp
