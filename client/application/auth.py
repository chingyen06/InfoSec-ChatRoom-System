"""In-memory authentication and work ownership for one client event loop.

Only existing /register, /login and /users/{username} routes are used. Tokens
stay opaque: the server decides validity/expiry, and an authenticated 401 requires
a fresh login. No JWT claims, refresh route, file or key store is involved.

Cancellation is best effort (HTTP workers may still be running). Each operation
also checks its generation before returning a result or changing login state.
Consumers must check accepts(result.context) immediately before applying queued
results. Operations passed to run() must return data rather than mutate UI state.
"""

from __future__ import annotations

import asyncio
import math
import time
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, replace
from enum import StrEnum
from typing import Any, Generic, Protocol, TypeVar
from urllib.parse import quote

from client.application.context import ApplicationContractError, ContextStamp, LoginContext
from client.config import ClientSettings, validate_transport_urls
from client.domain.context import AccountScope, normalize_uuid
from client.transport.http_client import HttpClient, HttpClientError, HttpResponseError

T = TypeVar("T")


class AuthState(StrEnum):
    SIGNED_OUT = "signed_out"
    SIGNING_IN = "signing_in"
    SIGNED_IN = "signed_in"
    REAUTH_REQUIRED = "reauth_required"


class AuthenticationRequired(Exception):
    def __init__(self):
        super().__init__("A fresh login is required")


class AuthProtocolError(Exception):
    def __init__(self):
        super().__init__("Authentication response was invalid or inconsistent")


class StaleOperationError(Exception):
    def __init__(self):
        super().__init__("Operation belongs to an inactive login generation")


@dataclass(frozen=True, slots=True, repr=False)
class UserProfile:
    id: str
    username: str


@dataclass(frozen=True, slots=True, repr=False)
class AuthSession:
    context: LoginContext
    user: UserProfile


@dataclass(frozen=True, slots=True, repr=False)
class AuthenticatedResult(Generic[T]):
    """Credential-free origin plus data, suitable for checking queued results."""

    context: ContextStamp
    value: T


class RestClient(Protocol):
    async def request(
        self, method: str, path: str, *, token: str | None = None,
        params: Mapping[str, str | int | None] | None = None, json_body: object = None,
    ) -> Any: ...


def _credentials(username: str, password: str) -> None:
    if type(username) is not str or not username or type(password) is not str or not password:
        raise ApplicationContractError("Username and password must be nonempty text")
    try:
        username.encode("utf-8")
        password.encode("utf-8")
    except UnicodeError:
        raise ApplicationContractError("Credentials must be representable as UTF-8") from None


def _user(payload: object, username: str, account_id: str | None = None) -> UserProfile:
    try:
        if (
            type(payload) is not dict or type(payload.get("id")) is not str
            or payload.get("username") != username
        ):
            raise ValueError
        identifier = normalize_uuid(payload["id"])
        if account_id is not None and identifier != account_id:
            raise ValueError
        return UserProfile(identifier, username)
    except ValueError:
        raise AuthProtocolError() from None


def _token(payload: object) -> str:
    if type(payload) is not dict:
        raise AuthProtocolError()
    token, kind = payload.get("access_token"), payload.get("token_type")
    if (
        type(kind) is not str or kind.lower() != "bearer"
        or type(token) is not str or not token
        or any(not 33 <= ord(char) <= 126 for char in token)
    ):
        raise AuthProtocolError()
    return token


def _lifetime(payload: dict) -> int | None:
    """Seconds the token lasts, or None when the server does not extend logins."""
    value = payload.get("expires_in")
    return value if type(value) is int and 0 < value <= 31 * 86400 else None


class AuthService:
    """Own login state and background work; call all methods on one event loop.

    client_factory binds each REST client to its supplied settings; tests may
    supply an offline factory. logout/set_server invalidate state synchronously.
    Credentials are never persisted; passwords are used only by authentication
    requests. In-flight workers may retain their inputs until they finish.

    Any work for the login, including the chat window's polling, also extends it
    in the background once half of the token lifetime has passed. The server decides whether it may continue;
    login_id and all bound work stay valid because only the token is replaced.
    """

    REFRESH_RETRY = 30

    def __init__(self, settings: ClientSettings, *, client_factory: Callable[[ClientSettings], RestClient] = HttpClient,
                 clock: Callable[[], float] = time.monotonic):
        validate_transport_urls(settings.rest_url, settings.ws_url)
        self._settings = settings
        self._factory = client_factory
        self._client = client_factory(settings)
        self._generation = 0
        self._session: AuthSession | None = None
        self._state = AuthState.SIGNED_OUT
        self._jobs: set[asyncio.Task] = set()
        self._invalidation_listeners = set()
        self._clock = clock
        self._expires_at = self._refresh_at = self._refreshing = None
        self._auth_backoff = OrderedDict()

    def _check_auth_backoff(self, server):
        deadline = self._auth_backoff.get(server, 0)
        remaining = max(0, math.ceil(deadline - self._clock()))
        if remaining:
            raise HttpResponseError(429, None, (), retry_after=remaining)
        self._auth_backoff.pop(server, None)

    async def _auth_request(self, client, server, path, username, password):
        self._check_auth_backoff(server)
        try:
            return await client.request("POST", path, json_body={"username": username, "password": password})
        except HttpResponseError as error:
            if error.status_code == 429 and error.retry_after is not None:
                deadline = self._clock() + error.retry_after
                self._auth_backoff[server] = max(deadline, self._auth_backoff.get(server, 0))
                self._auth_backoff.move_to_end(server)
                while len(self._auth_backoff) > 16:
                    self._auth_backoff.popitem(last=False)
            raise

    def subscribe_invalidation(self, listener):
        """A synchronous local lifecycle hook; must only retire/schedule work."""
        if not callable(listener):
            raise ApplicationContractError("Login invalidation listener must be callable")
        self._invalidation_listeners.add(listener)
        return lambda: self._invalidation_listeners.discard(listener)

    def _notify_invalidation(self):
        for listener in tuple(self._invalidation_listeners):
            listener()

    def require_reauthentication(self, origin: ContextStamp):
        """Only a current, locally classified authentication failure may do this."""
        if not self.accepts(origin):
            raise StaleOperationError()
        self._invalidate(AuthState.REAUTH_REQUIRED)

    @property
    def state(self) -> AuthState:
        return self._state

    @property
    def current_session(self) -> AuthSession | None:
        return self._session

    def accepts(self, origin: ContextStamp) -> bool:
        return self._session is not None and self._session.context.accepts(origin)

    def bind_device(self, origin: ContextStamp, device_id: str | None) -> ContextStamp:
        """Change only device binding; invalidate work from the previous stamp."""
        if not self.accepts(origin):
            raise StaleOperationError()
        context = replace(self._session.context, device_id=device_id)
        if context.stamp != origin:
            # Keep login_id stable, but retire work even if a later bind restores
            # the same device ID (bound -> unbound -> bound).
            self._generation += 1
            self._session = AuthSession(context, self._session.user)
            for task in tuple(self._jobs):
                task.cancel()
            self._notify_invalidation()
        return context.stamp

    def _invalidate(self, state: AuthState) -> None:
        self._generation += 1
        self._session = None
        self._expires_at = self._refresh_at = None
        self._state = state
        for task in tuple(self._jobs):
            task.cancel()
        self._notify_invalidation()

    def logout(self) -> None:
        self._invalidate(AuthState.SIGNED_OUT)

    def set_server(self, settings: ClientSettings) -> None:
        validate_transport_urls(settings.rest_url, settings.ws_url)
        self.logout()
        client = self._factory(settings)
        self._settings, self._client = settings, client

    def _check_generation(self, generation: int) -> None:
        if generation != self._generation:
            raise StaleOperationError()

    def _finished(self, task: asyncio.Task) -> None:
        self._jobs.discard(task)
        # A cancelled caller can no longer consume a cancellation-resistant job.
        if not task.cancelled():
            task.exception()

    async def _execute(self, operation: Awaitable[T], generation: int) -> T:
        task = asyncio.create_task(operation)
        self._jobs.add(task)
        task.add_done_callback(self._finished)
        try:
            # wait() leaves cancellation ownership here. A cancelled caller must
            # return promptly even when its job suppresses CancelledError.
            await asyncio.wait({task})
            result = task.result()
        except asyncio.CancelledError:
            task.cancel()
            raise
        except Exception:
            self._check_generation(generation)
            raise
        self._check_generation(generation)
        return result

    async def register(self, username: str, password: str) -> UserProfile:
        """Register only; success does not log in or replace an existing login."""
        _credentials(username, password)
        server = self._settings.rest_url
        self._check_auth_backoff(server)
        generation, client = self._generation, self._client

        async def operation():
            payload = await self._auth_request(client, server, "/register", username, password)
            self._check_generation(generation)
            return _user(payload, username)

        return await self._execute(operation(), generation)

    async def login(self, username: str, password: str) -> AuthSession:
        """A new attempt immediately invalidates every previous login and job."""
        _credentials(username, password)
        self._check_auth_backoff(self._settings.rest_url)
        self._invalidate(AuthState.SIGNING_IN)
        generation, client, server = self._generation, self._client, self._settings.rest_url

        async def operation():
            payload = await self._auth_request(client, server, "/login", username, password)
            self._check_generation(generation)
            token = _token(payload)
            profile = await client.request("GET", "/users/" + quote(username, safe=""), token=token)
            self._check_generation(generation)
            user = _user(profile, username)
            return AuthSession(LoginContext(AccountScope(server, user.id), token), user), _lifetime(payload)

        started = self._clock()
        try:
            session, lifetime = await self._execute(operation(), generation)
        except BaseException:
            if generation == self._generation:
                self._invalidate(AuthState.SIGNED_OUT)
            raise
        self._session, self._state = session, AuthState.SIGNED_IN
        self._schedule_refresh(started, lifetime)
        return session

    def _schedule_refresh(self, started: float, lifetime: int | None) -> None:
        expires_at = None if lifetime is None else started + lifetime
        # An unchanged expiry means the login reached the server's total limit.
        extended = expires_at is not None and (self._expires_at is None or expires_at > self._expires_at + 1)
        self._refresh_at = started + lifetime / 2 if extended else None
        self._expires_at = expires_at

    def _refresh_if_due(self) -> None:
        if (self._session is None or self._refreshing is not None or self._refresh_at is None
                or self._clock() < self._refresh_at):
            return
        # Callers keep using the current token, which is still valid.
        task = self._refreshing = asyncio.create_task(self._refresh(self._session.context, self._client))
        self._jobs.add(task)
        task.add_done_callback(self._refreshed)

    def _refreshed(self, task: asyncio.Task) -> None:
        self._refreshing = None
        self._finished(task)

    async def _refresh(self, context: LoginContext, client: RestClient) -> None:
        started = self._clock()
        self._refresh_at = started + self.REFRESH_RETRY
        try:
            payload = await client.request("POST", "/login/refresh", token=context.access_token)
            token = _token(payload)
        except HttpResponseError as error:
            session = self._session
            if (error.status_code == 429 and error.retry_after is not None and session is not None
                    and session.context.login_id == context.login_id):
                self._refresh_at = max(self._refresh_at or 0, self._clock() + error.retry_after)
            return
        except (HttpClientError, AuthProtocolError):
            # Ordinary requests report an ended login; this one only tries again.
            return
        session = self._session
        if session is None or session.context.login_id != context.login_id:
            return
        self._session = AuthSession(replace(session.context, access_token=token), session.user)
        self._schedule_refresh(started, _lifetime(payload))

    async def run(self, operation: Callable[[LoginContext], Awaitable[T]]) -> AuthenticatedResult[T]:
        """Run work for the active login; discard results/errors after a switch."""
        self._refresh_if_due()
        session = self._session
        if session is None:
            raise AuthenticationRequired()
        generation = self._generation

        async def invoke():
            return await operation(session.context)

        try:
            result = await self._execute(invoke(), generation)
        except Exception as error:
            if not self.accepts(session.context.stamp):
                raise StaleOperationError() from None
            if isinstance(error, HttpResponseError) and error.status_code == 401:
                self._invalidate(AuthState.REAUTH_REQUIRED)
                raise AuthenticationRequired() from None
            raise
        if not self.accepts(session.context.stamp):
            raise StaleOperationError()
        return AuthenticatedResult(session.context.stamp, result)

    async def request(
        self, method: str, path: str, *,
        params: Mapping[str, str | int | None] | None = None, json_body: object = None,
    ) -> AuthenticatedResult[Any]:
        """Authenticated REST request, with automatic handling of a current 401."""
        client = self._client

        async def operation(context):
            return await client.request(method, path, token=context.access_token, params=params, json_body=json_body)

        return await self.run(operation)

    async def get_self(self) -> AuthenticatedResult[UserProfile]:
        """Re-query the known username; the backend has no /me endpoint."""
        session, client = self._session, self._client
        if session is None:
            raise AuthenticationRequired()

        async def operation(context):
            profile = await client.request("GET", "/users/" + quote(session.user.username, safe=""), token=context.access_token)
            return _user(profile, session.user.username, context.scope.account_id)

        return await self.run(operation)
