"""Minimal application dependencies; adapters implement these structurally.

Networking and identity lookup are asynchronous. MessageStore retains the
existing synchronous repository shape; a UI integration must dispatch blocking
storage work off its UI thread. No Server, protocol or recovery imports are
required to implement a test substitute.
"""

from typing import Protocol, runtime_checkable

from client.application.context import LoginContext
from client.application.events import ApplicationEvent, FrameReceived
from client.application.identity import DeviceIdentity
from client.domain.context import AccountScope
from client.domain.messages import MessageEnvelope


@runtime_checkable
class Transport(Protocol):
    async def connect(self, context: LoginContext) -> None:
        """Bind the connection to this login; tag callbacks with its stamp."""
        ...

    async def send_frame(self, raw_frame: str) -> None:
        """Write prepared JSON text; success does not acknowledge Server storage."""
        ...

    async def receive_frame(self) -> FrameReceived:
        """Return unverified input tagged with the originating connection context."""
        ...

    async def close(self) -> None:
        """Release the connection and cancel its pending receive operation."""
        ...


@runtime_checkable
class MessageStore(Protocol):
    @property
    def scope(self) -> AccountScope:
        """The fixed server/account owning this store."""
        ...

    def save_message(self, message: MessageEnvelope) -> MessageEnvelope:
        """Persist an opaque envelope; does not verify or decrypt it."""
        ...

    def get_message(self, message_id: str) -> MessageEnvelope | None:
        ...


@runtime_checkable
class IdentityProvider(Protocol):
    async def load_identity(self, scope: AccountScope) -> DeviceIdentity | None:
        """Load references for this scope, or None when not provisioned.

        Implementations belong to the device/key-management integration. They
        must not silently generate a replacement for a missing identity.
        """
        ...


@runtime_checkable
class EventSink(Protocol):
    def publish(self, event: ApplicationEvent) -> None:
        """Enqueue without blocking; consumers check the active login's stamp."""
        ...
