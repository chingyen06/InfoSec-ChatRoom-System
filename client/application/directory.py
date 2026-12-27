"""Scoped user/device discovery; server public keys remain unverified candidates.

An active listing is a snapshot, not a trust decision or a promise that a device
will remain active. A single-device public-key response has no revocation state;
UNKNOWN must not be treated as ACTIVE. Cryptographic key parsing, fingerprints,
trust and device verification remain the responsibility of Member 3 adapters.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, replace
from enum import StrEnum
from urllib.parse import quote

from client.application.auth import (
    AuthenticatedResult,
    AuthenticationRequired,
    AuthService,
    StaleOperationError,
    UserProfile,
)
from client.application.context import ApplicationContractError, ContextStamp
from client.domain.context import normalize_uuid
from client.storage.conversations import ConversationReference, ConversationRepository
from client.storage.database import LocalDatabase
from client.storage.messages import MessageRepository
from client.transport.http_client import HttpResponseError


class DirectoryProtocolError(Exception):
    def __init__(self):
        super().__init__("User or device response was invalid or inconsistent")


class PeerStatus(StrEnum):
    USER_NOT_FOUND = "user_not_found"
    NO_ACTIVE_DEVICES = "no_active_devices"
    CANDIDATES_AVAILABLE = "candidates_available"


class DeviceAvailability(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"
    UNKNOWN = "unknown"


class KeyTrust(StrEnum):
    UNVERIFIED = "unverified"


class PeerDeviceStatus(StrEnum):
    USER_NOT_FOUND = "user_not_found"
    NOT_ACTIVE = "not_active"
    CANDIDATE_AVAILABLE = "candidate_available"


@dataclass(frozen=True, slots=True, repr=False)
class DeviceCandidate:
    device_id: str
    user_id: str
    name: str
    x25519_public_key: str
    ed25519_public_key: str
    availability: DeviceAvailability
    username: str | None = None

    @property
    def trust(self) -> KeyTrust:
        return KeyTrust.UNVERIFIED


@dataclass(frozen=True, slots=True, repr=False)
class PeerLookup:
    status: PeerStatus
    user: UserProfile | None
    devices: tuple[DeviceCandidate, ...]


@dataclass(frozen=True, slots=True, repr=False)
class PeerDeviceCheck:
    status: PeerDeviceStatus
    user: UserProfile | None
    candidate: DeviceCandidate | None


def _username(value: str) -> str:
    if type(value) is not str or not 1 <= len(value) <= 64:
        raise ApplicationContractError("Username must contain between 1 and 64 characters")
    try:
        return quote(value, safe="")
    except UnicodeError:
        raise ApplicationContractError("Username must be representable as UTF-8") from None


def _identifier(value: str) -> str:
    try:
        return normalize_uuid(value)
    except ValueError:
        raise ApplicationContractError("Directory identifier must be a UUID") from None


def _profile(payload: object, username: str) -> UserProfile:
    try:
        if type(payload) is not dict or payload.get("username") != username or type(payload.get("id")) is not str:
            raise ValueError
        return UserProfile(normalize_uuid(payload["id"]), username)
    except ValueError:
        raise DirectoryProtocolError() from None


def _device(payload: object, owner: str | None, source: str) -> DeviceCandidate:
    try:
        if type(payload) is not dict:
            raise ValueError
        if any(type(payload.get(key)) is not str or not payload[key]
               for key in ("id", "user_id", "name", "x25519_public_key", "ed25519_public_key")):
            raise ValueError
        device_id, user_id = normalize_uuid(payload["id"]), normalize_uuid(payload["user_id"])
        if owner is not None and user_id != owner:
            raise ValueError
        if source == "own":
            status = payload.get("status")
            if status not in ("active", "revoked"):
                raise ValueError
            availability = DeviceAvailability(status)
        elif source == "active":
            if "status" in payload and payload["status"] != "active":
                raise ValueError
            availability = DeviceAvailability.ACTIVE
        else:
            availability = DeviceAvailability.UNKNOWN
        return DeviceCandidate(device_id, user_id, payload["name"], payload["x25519_public_key"],
                               payload["ed25519_public_key"], availability)
    except ValueError:
        raise DirectoryProtocolError() from None


def _devices(payload: object, owner: str, source: str) -> tuple[DeviceCandidate, ...]:
    if type(payload) is not list:
        raise DirectoryProtocolError()
    result = tuple(_device(item, owner, source) for item in payload)
    if len({item.device_id for item in result}) != len(result):
        raise DirectoryProtocolError()
    return result


def parse_own_device(payload: object, account_id: str) -> DeviceCandidate:
    """Validate a registration response with the same rules as the own-device list."""
    return _device(payload, account_id, "own")


class DirectoryService:
    def __init__(self, auth: AuthService, database: LocalDatabase):
        self._auth = auth
        self._database = database

    def _origin(self) -> ContextStamp:
        session = self._auth.current_session
        if session is None:
            raise AuthenticationRequired()
        return session.context.stamp

    def _check(self, origin: ContextStamp) -> None:
        if not self._auth.accepts(origin):
            raise StaleOperationError()

    async def _read(self, origin: ContextStamp, path: str):
        self._check(origin)
        result = await self._auth.request("GET", path)
        self._check(origin)
        if result.context != origin:
            raise StaleOperationError()
        return result.value

    async def find_peer(self, username: str) -> AuthenticatedResult[PeerLookup]:
        path, origin = "/users/" + _username(username), self._origin()
        try:
            user = _profile(await self._read(origin, path), username)
            devices = _devices(await self._read(origin, path + "/devices"), user.id, "active")
            devices = tuple(replace(item, username=user.username) for item in devices)
        except HttpResponseError as error:
            if error.status_code != 404:
                raise
            self._check(origin)
            return AuthenticatedResult(origin, PeerLookup(PeerStatus.USER_NOT_FOUND, None, ()))
        status = PeerStatus.CANDIDATES_AVAILABLE if devices else PeerStatus.NO_ACTIVE_DEVICES
        return AuthenticatedResult(origin, PeerLookup(status, user, devices))

    async def list_own_devices(self) -> AuthenticatedResult[tuple[DeviceCandidate, ...]]:
        origin = self._origin()
        devices = _devices(await self._read(origin, "/devices"), origin.scope.account_id, "own")
        username = self._auth.current_session.user.username
        return AuthenticatedResult(origin, tuple(replace(item, username=username) for item in devices))

    async def get_device(
        self, device_id: str, *, expected_user_id: str | None = None,
    ) -> AuthenticatedResult[DeviceCandidate | None]:
        """Public-key lookup, including old devices; availability is UNKNOWN."""
        device_id = _identifier(device_id)
        owner = _identifier(expected_user_id) if expected_user_id is not None else None
        origin = self._origin()
        try:
            device = _device(await self._read(origin, "/devices/" + device_id), owner, "public")
        except HttpResponseError as error:
            if error.status_code != 404:
                raise
            self._check(origin)
            return AuthenticatedResult(origin, None)
        if device.device_id != device_id:
            raise DirectoryProtocolError()
        return AuthenticatedResult(origin, device)

    async def check_peer_device(self, username: str, device_id: str) -> AuthenticatedResult[PeerDeviceCheck]:
        """Re-query active membership; absence does not prove revocation."""
        device_id = _identifier(device_id)
        result = await self.find_peer(username)
        peer = result.value
        candidate = next((item for item in peer.devices if item.device_id == device_id), None)
        status = (PeerDeviceStatus.USER_NOT_FOUND if peer.user is None else
                  PeerDeviceStatus.CANDIDATE_AVAILABLE if candidate is not None else PeerDeviceStatus.NOT_ACTIVE)
        return AuthenticatedResult(result.context, PeerDeviceCheck(status, peer.user, candidate))

    async def open_conversation(self, peer: AuthenticatedResult[PeerLookup]) -> AuthenticatedResult[ConversationReference]:
        """Open local history even with no active device; no Crypto Session starts.

        Blocking storage uses the captured account scope. If cancelled during a
        write, the worker may finish in that old scope, but cannot affect another
        account or publish its result into a new login. Public keys are not saved
        as local identity keys or marked trusted.
        """
        self._check(peer.context)
        if peer.value.user is None or peer.value.status == PeerStatus.USER_NOT_FOUND:
            raise ApplicationContractError("A known peer is required to open a conversation")
        session = self._auth.current_session
        user = peer.value.user

        async def operation(context):
            if context.stamp != peer.context:
                raise StaleOperationError()

            def store():
                MessageRepository(self._database, context.scope).save_account(session.user.username)
                return ConversationRepository(self._database, context.scope).open_conversation(user.id, user.username)

            return await asyncio.to_thread(store)

        return await self._auth.run(operation)
