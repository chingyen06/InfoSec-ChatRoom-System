"""Application operations for the login and local-history UI; no Tk dependency."""

import asyncio
from dataclasses import dataclass

from client.application.auth import AuthService, AuthenticatedResult, AuthenticationRequired, StaleOperationError, UserProfile
from client.application.context import ApplicationContractError, ContextStamp
from client.application.backups import BackupService
from client.application.directory import DirectoryService
from client.application.device_initialization import DeviceInitializationService
from client.application.lifecycle import LifecycleStatus, MessagingLifecycle
from client.application.recent_history import RecentHistoryService
from client.protocol.constants import MAX_PLAINTEXT_BYTES
from client.config import ClientSettings
from client.storage.database import DATABASE_FILENAME, LocalDatabase
from client.storage.queries import MessageQueries


@dataclass(frozen=True, slots=True, repr=False)
class SessionView:
    context: ContextStamp
    username: str


@dataclass(frozen=True, slots=True, repr=False)
class ConversationView:
    peer_id: str
    title: str
    message_count: int


@dataclass(frozen=True, slots=True, repr=False)
class HistoryRow:
    message_id: str
    created_at: str
    direction: str
    message_type: str
    security: str
    sequence: int | None
    session_id: str | None


@dataclass(frozen=True, slots=True, repr=False)
class HistoryPage:
    peer_id: str
    rows: tuple[HistoryRow, ...]
    next_cursor: str | None


@dataclass(frozen=True, slots=True, repr=False)
class OutboxRow:
    local_id: str
    peer_id: str
    recipient_device_id: str
    session_id: str | None
    state: str
    attempts: int
    server_message_id: str | None


@dataclass(frozen=True, slots=True, repr=False)
class ChatUpdate:
    view: object
    batch: object
    sessions: tuple
    outbox: tuple[OutboxRow, ...]


@dataclass(frozen=True, slots=True, repr=False)
class ChatAction:
    runtime_id: str | None
    value: object


@dataclass(frozen=True, slots=True, repr=False)
class MessageContent:
    message_id: str
    status: object
    plaintext: bytes | None


class BrowserApplication:
    """Use from the worker event loop; only credential-free DTOs reach the UI."""

    def __init__(self, settings: ClientSettings, *, client_factory=None, page_size: int = 50, identity_provider=None,
                 security_provider=None, transport_factory=None, backup_security_provider=None):
        self._settings = settings
        self._database = LocalDatabase(settings.data_dir / DATABASE_FILENAME)
        self._auth = AuthService(settings, **({"client_factory": client_factory} if client_factory else {}))
        self._backups = BackupService(self._auth, self._database, settings.data_dir, security_provider=backup_security_provider)
        self._directory = DirectoryService(self._auth, self._database)
        self._recent = RecentHistoryService(self._auth, self._database)
        self._devices = DeviceInitializationService(self._auth, self._database, identity_provider)
        self._messaging = MessagingLifecycle(
            self._auth, self._database, self._directory, identity_provider=identity_provider, security_provider=security_provider,
            **({"transport_factory": transport_factory} if transport_factory else {}),
        )
        self._page_size = page_size
        self._server_generation = 0

    def _server(self, server_url: str) -> int:
        self._settings = ClientSettings.from_env(
            {}, rest_url=server_url, data_dir=str(self._settings.data_dir), log_level=self._settings.log_level,
        )
        self._auth.set_server(self._settings)
        self._server_generation += 1
        return self._server_generation

    async def login(self, server_url: str, username: str, password: str) -> SessionView:
        generation = self._server(server_url)
        await self._messaging.stop()
        await self._recent.drain()
        await self._backups.drain()
        if generation != self._server_generation:
            raise StaleOperationError()
        session = await self._auth.login(username, password)
        return SessionView(session.context.stamp, session.user.username)

    async def register(self, server_url: str, username: str, password: str) -> UserProfile:
        generation = self._server(server_url)
        await self._messaging.stop()
        await self._recent.drain()
        await self._backups.drain()
        if generation != self._server_generation:
            raise StaleOperationError()
        return await self._auth.register(username, password)

    async def logout(self) -> None:
        self._auth.logout()
        await self._messaging.stop()
        await self._recent.drain()
        await self._backups.drain()

    async def backup_view(self, *, origin=None):
        return await self._backups.view(origin=origin)

    async def create_backup(self, backup_ref, *, origin=None):
        return await self._backups.create(backup_ref, origin=origin)

    async def preview_restore(self, backup_ref, *, origin=None):
        return await self._backups.preview(backup_ref, origin=origin)

    async def restore_backup(self, backup_ref, preview_id, *, origin=None):
        return await self._backups.restore(backup_ref, preview_id, origin=origin)

    async def find_peer(self, username: str):
        return await self._directory.find_peer(username)

    async def open_conversation(self, peer):
        return await self._directory.open_conversation(peer)

    async def own_devices(self):
        return await self._directory.list_own_devices()

    async def initialize_device(self):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        origin = session.context.stamp
        self._backups.invalidate()
        await self._messaging.stop()
        await self._recent.drain()
        await self._backups.drain()
        if not self._auth.accepts(origin):
            raise StaleOperationError()
        return await self._devices.initialize()

    async def start_messaging(self):
        return await self._messaging.start(self._settings)

    async def stop_messaging(self):
        return await self._messaging.stop()

    async def messaging_view(self):
        return self._messaging.view

    async def messaging_events(self):
        return self._messaging.drain_event_batch()

    async def start_handshake(self, username, device_id):
        return await self._messaging.handshake(username, device_id)

    async def prepare_peer(self, username, device_id):
        """Approve a selected peer before accepting its incoming handshake."""
        return await self._messaging.prepare_peer(username, device_id)

    async def send_message(self, **intent):
        return await self._messaging.send(**intent)

    async def retry_message(self, local_id):
        return await self._messaging.retry_send(local_id)

    async def local_content(self, message_id):
        return await self._messaging.local_content(message_id)

    async def chat_updates(self):
        """Drain events last, after awaited DB reads and generation checks."""
        async def operation(context):
            view = self._messaging.view
            connected = view.status == LifecycleStatus.CONNECTED
            rows = await self._messaging.outbox_items() if connected else ()
            if self._messaging.view.runtime_id != view.runtime_id:
                raise StaleOperationError()
            summaries = tuple(OutboxRow(row.local_id, row.peer_id, row.recipient_device_id, row.session_id,
                                        row.state.value, row.attempt_count, row.server_message_id) for row in rows)
            return ChatUpdate(view, self._messaging.drain_event_batch(), self._messaging.session_snapshots() if connected else (), summaries)
        return await self._auth.run(operation)

    async def _chat_action(self, operation, *, changes_runtime=False):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        origin, runtime = session.context.stamp, self._messaging.view.runtime_id
        value = await operation()
        if not self._auth.accepts(origin):
            raise StaleOperationError()
        current = self._messaging.view.runtime_id
        if not changes_runtime and current != runtime:
            raise StaleOperationError()
        return AuthenticatedResult(origin, ChatAction(current, value))

    async def chat_connect(self):
        return await self._chat_action(self.start_messaging, changes_runtime=True)

    async def chat_stop(self):
        return await self._chat_action(self.stop_messaging, changes_runtime=True)

    async def chat_handshake(self, username, device_id):
        return await self._chat_action(lambda: self.start_handshake(username, device_id))

    async def chat_send(self, *, local_id, session_id, peer_user_id, peer_device_id, text):
        try:
            if type(text) is not str or not text.strip():
                raise ValueError
            plaintext = text.encode("utf-8")
            if len(plaintext) > MAX_PLAINTEXT_BYTES:
                raise ValueError
        except (ValueError, UnicodeError):
            raise ApplicationContractError("Chat message must be nonempty UTF-8 text within the protocol limit") from None
        return await self._chat_action(lambda: self.send_message(local_id=local_id, session_id=session_id,
                                       peer_user_id=peer_user_id, peer_device_id=peer_device_id, plaintext=plaintext))

    async def chat_retry_send(self, local_id):
        return await self._chat_action(lambda: self.retry_message(local_id))

    async def chat_retry_receive(self, message_id, *, pending=False):
        return await self._chat_action(lambda: self._messaging.retry_receive_pending(message_id) if pending
                                       else self._messaging.retry_receive_state(message_id))

    async def chat_content(self, message_id):
        async def operation():
            result = await self.local_content(message_id)
            return MessageContent(message_id, result.value.status, result.value.plaintext)
        return await self._chat_action(operation)

    async def refresh_recent_history(self, peer_id, *, device_id=None, session_id=None):
        return await self._recent.refresh(peer_id, device_id=device_id, session_id=session_id)

    async def conversations(self) -> AuthenticatedResult[tuple[ConversationView, ...]]:
        async def operation(context):
            summaries = await asyncio.to_thread(MessageQueries(self._database, context.scope).list_conversations)
            return tuple(ConversationView(item.peer_id, item.peer_username or item.peer_id, item.message_count)
                         for item in summaries)

        return await self._auth.run(operation)

    async def history(self, peer_id: str, cursor: str | None = None, *, device_id=None, session_id=None) -> AuthenticatedResult[HistoryPage]:
        async def operation(context):
            page = await asyncio.to_thread(
                MessageQueries(self._database, context.scope).list_messages,
                peer_id, limit=self._page_size, cursor=cursor, device_id=device_id, session_id=session_id,
            )
            rows = []
            for envelope in page.messages:
                data = envelope.to_message_out()
                security = ("未驗證／未解密" if data["version"] == 2 else
                            "舊版資料／未驗證" if data["version"] == 1 else "未支援版本")
                rows.append(HistoryRow(
                    envelope.id, data["created_at"],
                    "送出" if envelope.sender_id == context.scope.account_id else "收到",
                    data["type"], security, data["sequence"], envelope.session_id,
                ))
            return HistoryPage(peer_id, tuple(rows), page.next_cursor)

        return await self._auth.run(operation)
