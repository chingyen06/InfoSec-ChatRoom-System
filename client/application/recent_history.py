"""Fetch one bounded recent-history snapshot, not full sync or live replay.

The server currently offers at most 100 records and no history cursor. Import
opaque message snapshots through the existing atomic repository, preserving all
fields and existing read/crypto state. Historical handshakes never reach crypto;
no Outbox entries, keys, delivery acknowledgements or sync checkpoints are made.
"""

from dataclasses import dataclass

from client.application.auth import AuthenticationRequired, StaleOperationError
from client.application.context import ApplicationContractError
from client.application.storage_work import StorageWork
from client.domain.context import AccountScopeError, normalize_uuid
from client.domain.message_metadata import normalize_session_id
from client.domain.messages import EnvelopeValidationError, MessageEnvelope
from client.storage.messages import MessageRepository

RECENT_HISTORY_LIMIT = 100


class RecentHistoryProtocolError(Exception):
    def __init__(self):
        super().__init__("Recent history response was invalid or did not match the requested conversation")


@dataclass(frozen=True, slots=True, repr=False)
class RecentHistoryResult:
    peer_id: str
    device_id: str | None
    session_id: str | None
    fetched: int
    inserted: int
    duplicates: int
    ignored_handshakes: int
    maximum: int = RECENT_HISTORY_LIMIT
    is_complete_history: bool = False


def _identifier(value):
    try:
        return normalize_uuid(value)
    except ValueError:
        raise ApplicationContractError("Recent history identifiers must be UUIDs") from None


def _messages(payload, scope, peer, device, session):
    if type(payload) is not list or len(payload) > RECENT_HISTORY_LIMIT:
        raise RecentHistoryProtocolError()
    messages, ignored = [], 0
    try:
        for item in payload:
            if type(item) is not dict:
                raise ValueError
            if item.get("type") == "key_exchange":
                # Older server data may contain archived key exchanges. Never
                # restore a handshake/session or import them as chat messages.
                ignored += 1
                continue
            if item.get("type") != "message":
                raise ValueError
            envelope = MessageEnvelope.from_message_out(item)
            if envelope.peer_for(scope.account_id) != peer:
                raise ValueError
            if session is not None and envelope.session_id != session:
                raise ValueError
            if device is not None:
                devices = tuple(normalize_uuid(item[field]) if item[field] is not None else None
                                for field in ("sender_device_id", "recipient_device_id"))
                if device not in devices:
                    raise ValueError
            messages.append(envelope)
    except (EnvelopeValidationError, AccountScopeError, ValueError, TypeError, RecursionError, OverflowError):
        raise RecentHistoryProtocolError() from None
    return tuple(messages), ignored


class RecentHistoryService:
    def __init__(self, auth, database):
        self._auth, self._database = auth, database
        self._storage = StorageWork()

    async def refresh(self, peer_id, *, device_id=None, session_id=None):
        peer = _identifier(peer_id)
        device = _identifier(device_id) if device_id is not None else None
        try:
            session_filter = normalize_session_id(session_id)
        except ValueError:
            raise ApplicationContractError("Recent history Session filter must be a UUIDv4") from None
        login = self._auth.current_session
        if login is None:
            raise AuthenticationRequired()
        origin, username = login.context.stamp, login.user.username
        params = {"peer_id": peer, "type": "message"}
        if device is not None:
            params["device_id"] = device
        if session_filter is not None:
            params["session_id"] = session_filter
        # Keep the HTTP guard separate from the storage guard. A current 401
        # invalidates login inside request(); nesting that in another auth.run
        # would obscure AuthenticationRequired as an old-generation failure.
        response = await self._auth.request("GET", "/messages", params=params)
        if response.context != origin or not self._auth.accepts(origin):
            raise StaleOperationError()

        async def operation(context):
            if context.stamp != origin:
                raise StaleOperationError()

            def store():
                messages, ignored = _messages(response.value, origin.scope, peer, device, session_filter)
                # Validation completes before any metadata or message writes.
                repository = MessageRepository(self._database, origin.scope)
                if messages:
                    repository.save_account(username)
                imported = repository.import_messages_atomic(messages)
                return RecentHistoryResult(peer, device, session_filter, len(response.value),
                                           imported.inserted, imported.skipped, ignored)

            return await self._storage.run(store)

        return await self._auth.run(operation)

    async def drain(self):
        """Wait for old-scope SQLite workers even if their callers were cancelled."""
        await self._storage.drain()

    async def close(self):
        await self._storage.close()
