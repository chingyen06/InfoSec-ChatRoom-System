"""Durable nonsecret stop intents in existing account settings; never remove bans."""

import json
import sqlite3
from contextlib import closing

from client.application.context import ApplicationContractError
from client.application.identity import DeviceIdentity
from client.domain.context import normalize_uuid
from client.storage.messages import MessageStorageError

_SETTING = "member2.revocations.v1"


class DeliveryBlocked(ApplicationContractError):
    pass


def peer_key(user, device):
    return normalize_uuid(user) + "/" + normalize_uuid(device)


def read_intents(connection, scope):
    row = connection.execute("SELECT settings_json FROM accounts WHERE server_url=? AND account_id=?",
                             (scope.server_url, scope.account_id)).fetchone()
    settings = json.loads(row[0]) if row else {}
    if type(settings) is not dict:
        raise ValueError
    data = settings.get(_SETTING, {"locals": {}, "peers": {}, "replay": {}})
    if type(data) is not dict or set(data) != {"locals", "peers", "replay"}:
        raise ValueError
    for device, item in data["locals"].items():
        normalize_uuid(device)
        if (type(item) is not dict or set(item) != {"x_ref", "e_ref", "keys", "metadata", "server"}
                or any(type(item[field]) is not str or not item[field] for field in ("x_ref", "e_ref"))
                or type(item["keys"]) is not bool or type(item["metadata"]) is not bool
                or item["server"] not in ("not_requested", "unknown", "confirmed")):
            raise ValueError
    for name in ("peers", "replay"):
        if type(data[name]) is not dict:
            raise ValueError
        for local, peers in data[name].items():
            normalize_uuid(local)
            if type(peers) is not dict:
                raise ValueError
            for key, value in peers.items():
                user, device = key.split("/")
                if key != peer_key(user, device) or (type(value) is not bool):
                    raise ValueError
    return settings, data


def check_delivery(connection, scope, local, user, device, *, replay=False, stop_root=None):
    """Use the same transaction as enqueue/claim, including other P2 processes."""
    try:
        _, data = read_intents(connection, scope)
        key = peer_key(user, device)
        if stop_root is not None:
            from client.storage.revocation_stops import StopRepository
            for item in StopRepository(stop_root, scope).read():
                if item["local"] == local and (item["kind"] == "local" or
                        (item["user"], item["device"]) == (user, device) and (item["kind"] == "peer" or replay)):
                    raise DeliveryBlocked("Delivery is blocked by a durable security decision")
        if (local in data["locals"] or key in data["peers"].get(local, {})
                or replay and key in data["replay"].get(local, {})):
            raise DeliveryBlocked("Delivery is blocked by a local security decision")
    except DeliveryBlocked:
        raise
    except (ValueError, TypeError, KeyError, AttributeError):
        raise MessageStorageError("Delivery security state unavailable") from None


class RevocationRepository:
    def __init__(self, database, scope):
        self.database, self.scope = database, scope

    def read(self):
        try:
            with closing(self.database.connect()) as connection:
                return read_intents(connection, self.scope)[1]
        except (sqlite3.Error, ValueError, TypeError, KeyError, AttributeError):
            raise MessageStorageError("Revocation state unavailable") from None

    def change(self, username, update, guard=lambda: None, *, revoke_device=None):
        try:
            with closing(self.database.connect()) as connection:
                with connection:
                    connection.execute("BEGIN IMMEDIATE")
                    settings, data = read_intents(connection, self.scope)
                    update(data)
                    settings[_SETTING] = data
                    guard()
                    connection.execute(
                        "INSERT INTO accounts(server_url,account_id,username,settings_json) VALUES(?,?,?,?) "
                        "ON CONFLICT(server_url,account_id) DO UPDATE SET settings_json=excluded.settings_json",
                        (self.scope.server_url, self.scope.account_id, username, json.dumps(settings)),
                    )
                    if revoke_device is not None:
                        connection.execute("UPDATE local_devices SET status='revoked',is_current=0 WHERE "
                            "server_url=? AND account_id=? AND device_id=?",
                            (self.scope.server_url, self.scope.account_id, revoke_device))
                    guard()
            return data
        except (sqlite3.Error, ValueError, TypeError, KeyError, AttributeError):
            raise MessageStorageError("Revocation state could not be saved") from None

    def begin_local(self, username, identity, server, guard):
        if type(identity) is not DeviceIdentity or identity.scope != self.scope:
            raise ApplicationContractError("Revocation identity mismatch")
        def update(data):
            previous = data["locals"].get(identity.device_id)
            if previous is None:
                previous = {"x_ref": identity.x25519_key_ref, "e_ref": identity.ed25519_key_ref,
                            "keys": False, "metadata": False, "server": "not_requested"}
                data["locals"][identity.device_id] = previous
            if (previous["x_ref"], previous["e_ref"]) != (identity.x25519_key_ref, identity.ed25519_key_ref):
                raise ApplicationContractError("Revocation identity changed")
            if server and previous["server"] != "confirmed":
                previous["server"] = "unknown"
        return self.change(username, update, guard, revoke_device=identity.device_id)

    def complete_local(self, username, device, field):
        if field not in ("keys", "metadata", "server"):
            raise ApplicationContractError("Invalid revocation stage")
        return self.change(username, lambda data: data["locals"][device].update({field: "confirmed" if field == "server" else True}))

    def peer(self, username, local, user, device, *, complete=False, replay_only=False, guard=lambda: None):
        key = peer_key(user, device)
        def update(data):
            peers = data["replay" if replay_only else "peers"].setdefault(normalize_uuid(local), {})
            peers[key] = peers.get(key, False) or complete
        return self.change(username, update, guard)
