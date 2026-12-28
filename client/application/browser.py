"""Application operations for the login and local-history UI; no Tk dependency."""

import asyncio
from dataclasses import dataclass

from client.application.auth import AuthService, AuthenticatedResult, AuthenticationRequired, StaleOperationError, UserProfile
from client.application.context import ApplicationContractError, ContextStamp
from client.application.archives import ArchiveService
from client.application.backups import BackupService
from client.application.directory import DirectoryService
from client.application.device_initialization import DeviceInitializationService
from client.application.device_keys import DeviceKeyService
from client.application.lifecycle import ContentStatus, LocalContent, LifecycleStatus, MessagingLifecycle
from client.application.recent_history import RecentHistoryService
from client.integrations.device_runtime import endpoint_key
from client.application.trust import TrustService
from client.application.revocation_policy import RevocationPolicy
from client.application.revocations import RevocationService
from client.application.safety import SafetyService
from client.application.device_initialization import DeviceInitStatus
from client.application.outbox import SendStatus
from client.protocol.constants import MAX_PLAINTEXT_BYTES
from client.config import ClientSettings
from client.storage.database import DATABASE_FILENAME, LocalDatabase
from client.storage.device_keys import DeviceKeyRepository
from client.storage.queries import MessageQueries


@dataclass(frozen=True, slots=True, repr=False)
class SessionView:
    context: ContextStamp
    username: str
    trust_required: bool = False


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
    peer_device_id: str | None = None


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
    safety: object = None
    archive_state: str = "locked"


@dataclass(frozen=True, slots=True, repr=False)
class ChatAction:
    runtime_id: str | None
    value: object


@dataclass(frozen=True, slots=True, repr=False)
class MessageContent:
    message_id: str
    status: object
    plaintext: bytes | None
    expires_at: int | None = None


class BrowserApplication:
    """Use from the worker event loop; only credential-free DTOs reach the UI."""

    def __init__(self, settings: ClientSettings, *, client_factory=None, page_size: int = 50, identity_provider=None,
                 security_provider=None, transport_factory=None, backup_security_provider=None, device_key_access=None,
                 device_integrations=None):
        if device_integrations is not None and device_integrations.key_access is not device_key_access:
            raise ApplicationContractError("Device providers must share their unlock owner")
        self._device_integrations, self._closed = device_integrations, False
        self._settings = settings
        self._database = LocalDatabase(settings.data_dir / DATABASE_FILENAME)
        self._revocation_policy = (RevocationPolicy(self._database, device_integrations.key_access.root)
                                   if device_integrations is not None else None)
        if device_integrations is not None:
            device_integrations.policy = self._revocation_policy
        self._auth = AuthService(settings, **({"client_factory": client_factory} if client_factory else {}))
        self._archives = (ArchiveService(self._auth, device_key_access, self._database, self._revocation_policy)
                          if device_integrations is not None else None)
        self._backups = BackupService(self._auth, self._database, settings.data_dir,
                                      security_provider=backup_security_provider, archive=self._archives)
        self._directory = DirectoryService(self._auth, self._database)
        self._recent = RecentHistoryService(self._auth, self._database)
        self._devices = DeviceInitializationService(self._auth, self._database,
            device_key_access if device_key_access is not None else identity_provider,
            remote_status_is_hint=device_integrations is not None)
        self._device_keys = DeviceKeyService(self._auth, self._database, device_key_access, revocation_policy=self._revocation_policy)
        self._messaging = MessagingLifecycle(
            self._auth, self._database, self._directory, identity_provider=identity_provider, security_provider=security_provider,
            **({"transport_factory": transport_factory} if transport_factory else {}),
            permission_guard=self._revocation_policy.allowed if self._revocation_policy else None,
            stop_root=self._revocation_policy.stop_root if self._revocation_policy else None,
            archive=self._archives, runtime_guard_factory=device_integrations.runtime_guard if device_integrations else None,
        )
        self._trust = TrustService(self._auth, self._database, self._directory, device_integrations, self.stop_messaging)
        self._revocations = RevocationService(self._auth, self._database, device_integrations, self._messaging, self._trust)
        if device_integrations is not None:
            self._trust.key_change_handler = self._revocations.key_changed
            device_integrations.trust_changed = self._revocations.key_changed
        self._safety = (SafetyService(self._auth, self._device_keys, self._devices, device_integrations,
                                      self._messaging, self._backups, self.stop_messaging)
                        if device_integrations is not None else None)
        self._page_size = page_size
        self._server_generation = 0
        from client.application.desktop_transfer import DesktopTransfer
        self._transfer = DesktopTransfer(self)
        self._unsubscribe_integration = self._auth.subscribe_invalidation(self._integration_changed)

    def _integration_changed(self):
        self._transfer.invalidate()
        if self._device_integrations is not None:
            session = self._auth.current_session
            self._device_integrations.context_changed(session.context.stamp if session else None)

    def _server(self, server_url: str) -> int:
        if self._closed:
            raise ApplicationContractError("Application is closed")
        self._server_generation += 1
        self._auth.logout()
        previous = self._settings
        settings = ClientSettings.from_env(
            {}, rest_url=server_url, data_dir=str(self._settings.data_dir), log_level=self._settings.log_level,
        )
        self._settings = (ClientSettings(settings.rest_url, previous.ws_url, settings.data_dir, settings.log_level)
                          if endpoint_key(settings.rest_url) == endpoint_key(previous.rest_url) else settings)
        self._auth.set_server(self._settings)
        return self._server_generation

    async def login(self, server_url: str, username: str, password: str) -> SessionView:
        generation = self._server(server_url)
        await self._messaging.stop()
        await self._revocations.drain()
        await self._trust.drain()
        await self._recent.drain()
        await self._backups.drain()
        await self._device_keys.drain()
        if self._device_integrations is not None:
            await self._device_integrations.drain()
            self._device_integrations.validate_endpoint(self._settings)
        if generation != self._server_generation:
            raise StaleOperationError()
        session = await self._auth.login(username, password)
        self._integration_changed()
        if self._archives:
            await self._archives.cleanup()
            if not self._auth.accepts(session.context.stamp):
                raise StaleOperationError()
        if self._safety is not None:
            self._safety.invalidate()
        return SessionView(session.context.stamp, session.user.username, self._device_integrations is not None)

    async def register(self, server_url: str, username: str, password: str) -> UserProfile:
        generation = self._server(server_url)
        await self._messaging.stop()
        await self._revocations.drain()
        await self._trust.drain()
        await self._recent.drain()
        await self._backups.drain()
        await self._device_keys.drain()
        if self._device_integrations is not None:
            await self._device_integrations.drain()
            self._device_integrations.validate_endpoint(self._settings)
        if generation != self._server_generation:
            raise StaleOperationError()
        return await self._auth.register(username, password)

    async def logout(self) -> None:
        self._auth.logout()
        await self._messaging.stop()
        await self._revocations.drain()
        await self._trust.drain()
        await self._recent.drain()
        await self._backups.drain()
        await self._device_keys.drain()
        if self._device_integrations is not None:
            await self._device_integrations.drain(retry_failed=True)

    async def close(self):
        """Terminal cleanup; retain failed owners so a subsequent close can retry."""
        self._closed = True
        if self._safety is not None:
            self._safety.close()
        self._auth.logout()
        await self._transfer.close()
        await self._revocations.close()
        operations = [self._messaging.close(), self._trust.close(), self._recent.close(), self._backups.close(), self._device_keys.close()]
        if self._device_integrations is not None:
            operations.append(self._device_integrations.close())
            operations.append(self._revocation_policy.close())
            operations.append(self._archives.close())
        results = await asyncio.gather(*operations, return_exceptions=True)
        if any(isinstance(result, BaseException) for result in results):
            raise ApplicationContractError("Application resources have not finished closing")
        self._unsubscribe_integration()

    async def device_key_view(self, *, origin=None):
        return await self._device_keys.view(origin=origin)

    async def _prepare_key_change(self, origin):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        if origin is not None and session.context.stamp != origin:
            raise StaleOperationError()
        if self._safety is not None:
            self._safety.invalidate()
        current = self._auth.bind_device(session.context.stamp, None)
        self._device_keys.clear_unlock(current)
        if self._device_integrations is not None:
            self._device_integrations.retire(keep_context=True)
        self._backups.invalidate()
        await self._messaging.stop()
        await self._revocations.drain()
        await self._trust.drain()
        await self._recent.drain()
        await self._backups.drain()
        await self._device_keys.drain()
        if self._device_integrations is not None:
            await self._device_integrations.drain()
        if not self._auth.accepts(current):
            raise StaleOperationError()
        return current

    async def create_device_keys(self, name, secret, *, origin=None):
        current = await self._prepare_key_change(origin)
        return await self._device_keys.create(name, secret, origin=current)

    async def unlock_device_keys(self, secret, *, origin=None):
        current = await self._prepare_key_change(origin)
        return await self._device_keys.unlock(secret, origin=current)

    async def lock_device_keys(self, *, origin=None):
        current = await self._prepare_key_change(origin)
        return await self._device_keys.lock(origin=current)

    async def cancel_device_key_operation(self, origin):
        session = self._auth.current_session
        if session is None or (session.context.scope, session.context.login_id) != (origin.scope, origin.login_id):
            raise StaleOperationError()
        if not self._device_keys.configured:
            return await self.device_key_view(origin=session.context.stamp)
        return await self.lock_device_keys(origin=session.context.stamp)

    async def manage_archive(self, *, origin, action, secret=None, confirmed=False):
        async def operation(context):
            if context.stamp != origin:
                raise StaleOperationError()
            if self._archives is None or action not in ("lock", "create", "read", "enable", "rotate", "revoke"):
                raise ApplicationContractError("Archive unavailable")
            if action != "lock":
                self._safety.require("backup_key")
            if action not in ("read", "lock") and confirmed is not True:
                raise ApplicationContractError("Explicit archive confirmation required")
            self._backups.invalidate_preview()
            try:
                return await self._archives.change(origin, action, secret)
            finally:
                if self._auth.accepts(origin):
                    self._backups.invalidate_preview()
        return await self._auth.run(operation)

    async def transfer(self, action, *, origin, dialog, **inputs):
        return await self._transfer.perform(action, origin, dialog, **inputs)

    async def backup_view(self, *, origin=None):
        return await self._backups.view(origin=origin)

    async def change_backup_key(self, *, origin, confirmed=False, rotate=False):
        if confirmed is not True or type(rotate) is not bool or self._safety is None:
            raise ApplicationContractError("Explicit backup key confirmation required")
        self._safety.require("backup_key")
        return await self._backups.change_key(origin, rotate=rotate)

    async def create_backup(self, backup_ref, *, origin=None):
        if self._safety is not None and self._backups.configured:
            self._safety.require("backup")
        return await self._backups.create(backup_ref, origin=origin)

    async def preview_restore(self, backup_ref, *, origin=None):
        if self._safety is not None and self._backups.configured:
            self._safety.require("backup")
        return await self._backups.preview(backup_ref, origin=origin)

    async def restore_backup(self, backup_ref, preview_id, *, origin=None):
        if self._safety is not None and self._backups.configured:
            self._safety.require("backup")
        return await self._backups.restore(backup_ref, preview_id, origin=origin)

    async def find_peer(self, username: str):
        return await self._directory.find_peer(username)

    async def open_conversation(self, peer):
        return await self._directory.open_conversation(peer)

    async def own_devices(self):
        return await self._directory.list_own_devices()

    async def trust_view(self, *, origin=None):
        return await self._trust.view(origin=origin)

    async def initialize_trust(self, *, origin=None):
        return await self._trust.initialize(origin=origin)

    async def device_trust_states(self, devices, *, origin=None):
        from dataclasses import replace
        runtime = self._messaging.view.runtime_id
        result = await self._trust.listing(devices, origin=origin)
        if not result.value.stopped and runtime != self._messaging.view.runtime_id:
            raise StaleOperationError()
        return AuthenticatedResult(result.context, replace(result.value, runtime_id=self._messaging.view.runtime_id))

    async def client_safety(self, *, origin=None, probe=False):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        context = session.context.stamp
        if origin is not None and origin != context:
            raise StaleOperationError()
        value = (await self._safety.refresh(origin=context, acknowledge=True) if probe else self._safety.view()) if self._safety else None
        if not self._auth.accepts(context):
            raise StaleOperationError()
        return AuthenticatedResult(context, value)

    def check_ui_action(self, origin, runtime_id, *, updates=False, strict_runtime=False):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        current = session.context.stamp
        if (current.scope, current.login_id) != (origin.scope, origin.login_id) or not updates and current != origin:
            raise StaleOperationError()
        if strict_runtime and self._messaging.view.runtime_id != runtime_id:
            raise StaleOperationError()

    async def inspect_device_trust(self, username, device_id, *, origin=None):
        return await self._trust.inspect(username, device_id, origin=origin)

    async def approve_device_trust(self, ticket, expected, *, confirmed=False, origin=None):
        return await self._trust.approve(ticket, expected, confirmed=confirmed, origin=origin)

    async def cancel_trust_inspection(self, ticket):
        self._trust.cancel(ticket)

    async def local_revocation_view(self, *, origin=None):
        return await self._revocations.local_view(origin=origin)

    async def revoke_local_device(self, device_id, *, confirmed=False, server=False, secret=None, origin=None):
        return await self._revocations.revoke_local(device_id, confirmed=confirmed, server=server, secret=secret, origin=origin)

    async def peer_revocation_view(self, user_id, device_id, *, origin=None):
        return await self._revocations.peer_view(user_id, device_id, origin=origin)

    async def revoke_peer_trust(self, ticket, *, confirmed=False, origin=None):
        return await self._revocations.revoke_peer(ticket, confirmed=confirmed, origin=origin)

    async def initialize_device(self):
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        origin = session.context.stamp
        if self._revocation_policy is not None:
            decisions = await self._revocation_policy.refresh(origin.scope)
            if decisions["locals"] or self._revocation_policy.local_denied(origin.scope, origin.device_id):
                from client.application.revocation_policy import RevocationBlocked
                raise RevocationBlocked()
        if self._safety is not None:
            self._safety.require("initialize")
            self._archives.lock()
        if self._device_integrations is not None:
            self._device_integrations.retire(keep_context=True)
        self._backups.invalidate()
        await self._messaging.stop()
        await self._recent.drain()
        await self._backups.drain()
        if self._device_integrations is not None:
            await self._device_integrations.drain()
        if not self._auth.accepts(origin):
            raise StaleOperationError()
        async with self._device_keys.initialization():
            if not self._auth.accepts(origin):
                raise StaleOperationError()
            result = await self._devices.initialize()
            if self._safety is not None and result.value.status is DeviceInitStatus.READY:
                self._device_keys.initialized(result.context)
                self._safety.initialized()
                await self._backups.discover(result.context)
            return result

    async def start_messaging(self):
        if self._closed:
            raise ApplicationContractError("Application is closed")
        services = self._device_integrations
        original = self._auth.current_session.context.stamp if self._auth.current_session else None
        try:
            if self._safety is not None:
                await self._safety.refresh()
                if self._safety.view().state.value == "connected":
                    return self._messaging.view
                self._safety.require("connect")
            session = self._auth.current_session
            if services is not None and session is not None and session.context.device_id is not None:
                await services.drain()
                await services.prepare(session.context.stamp)
            view = await self._messaging.start(self._settings)
            if self._safety is not None:
                self._safety.view()
            if services is not None and view.status is not LifecycleStatus.CONNECTED:
                services.retire(keep_context=True)
                await services.drain()
            return view
        except BaseException:
            session = self._auth.current_session
            if original is not None and session is not None and (original.scope, original.login_id) == (session.context.scope, session.context.login_id):
                if services is not None:
                    services.retire(keep_context=True)
                await self._messaging.stop()
            raise

    async def stop_messaging(self):
        self._transfer.invalidate()
        if self._device_integrations is not None:
            self._device_integrations.retire(keep_context=True)
        view = await self._messaging.stop()
        if self._device_integrations is not None:
            await self._device_integrations.drain(retry_failed=True)
        return view

    async def messaging_view(self):
        return self._messaging.view

    async def messaging_events(self):
        return self._messaging.drain_event_batch()

    async def start_handshake(self, username, device_id):
        if self._safety is not None:
            self._safety.require("messaging")
        return await self._messaging.handshake(username, device_id)

    async def prepare_peer(self, username, device_id):
        """Approve a selected peer before accepting its incoming handshake."""
        if self._safety is not None:
            self._safety.require("messaging")
        return await self._messaging.prepare_peer(username, device_id)

    async def send_message(self, **intent):
        if self._safety is not None:
            self._safety.require("messaging")
        result = await self._messaging.send(**intent)
        if self._safety is not None and result.status in (SendStatus.PREPARATION_FAILED, SendStatus.NOT_READY):
            await self._safety.refresh()
        return result

    async def retry_message(self, local_id):
        if self._safety is not None:
            self._safety.require("messaging")
        return await self._messaging.retry_send(local_id)

    async def local_content(self, message_id):
        if self._safety is not None:
            current = self._safety.view()
            origin = self._auth.current_session.context.stamp
            if current.state.value in ("revoked", "revocation_pending"):
                return AuthenticatedResult(origin, LocalContent(ContentStatus.REVOKED))
            if current.state.value != "connected":
                await self.stop_messaging()
                if not self._auth.accepts(origin):
                    raise StaleOperationError()
        result = await self._messaging.local_content(message_id)
        if (self._archives and result.value.status == ContentStatus.MISSING_KEYS
                and self._safety.view().can_manage_backup_key):
            saved = await self._archives.read(origin, message_id)
            if not self._auth.accepts(origin):
                raise StaleOperationError()
            if saved is not None and self._safety.view().can_manage_backup_key:
                kind, text, expires = saved
                status = ContentStatus.ARCHIVED_SENT if kind == "sent" else ContentStatus.ARCHIVED_RECEIVED
                return AuthenticatedResult(origin, LocalContent(status, text, expires))
        return result

    async def chat_updates(self):
        """Drain events last, after awaited DB reads and generation checks."""
        async def operation(context):
            view = self._messaging.view
            connected = view.status == LifecycleStatus.CONNECTED
            if connected and self._safety is not None and not self._device_integrations.accepts(context.stamp):
                await self.stop_messaging()
                view, connected = self._messaging.view, False
            if connected and self._safety is not None:
                try:
                    await self._messaging.cleanup_inactive()
                except (asyncio.CancelledError, StaleOperationError):
                    raise
                except Exception:
                    if not self._auth.accepts(context.stamp):
                        raise StaleOperationError()
                    await self._safety.refresh()
                    if not self._auth.accepts(context.stamp):
                        raise StaleOperationError()
                    await self.stop_messaging()
                view = self._messaging.view
                connected = view.status == LifecycleStatus.CONNECTED
            rows = await self._messaging.outbox_items() if connected else ()
            if self._messaging.view.runtime_id != view.runtime_id:
                raise StaleOperationError()
            summaries = tuple(OutboxRow(row.local_id, row.peer_id, row.recipient_device_id, row.session_id,
                                        row.state.value, row.attempt_count, row.server_message_id) for row in rows)
            return ChatUpdate(view, self._messaging.drain_event_batch(), self._messaging.session_snapshots() if connected else (), summaries,
                              self._safety.view() if self._safety else None,
                              self._archives.status(context.stamp) if self._archives else "locked")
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

    async def chat_prepare_peer(self, username, device_id):
        return await self._chat_action(lambda: self.prepare_peer(username, device_id))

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
            return MessageContent(message_id, result.value.status, result.value.plaintext, result.value.expires_at)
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
                    data["recipient_device_id"] if envelope.sender_id == context.scope.account_id else data["sender_device_id"],
                ))
            return HistoryPage(peer_id, tuple(rows), page.next_cursor)

        return await self._auth.run(operation)
