"""Append-only nonsecret stop intents, independent of SQLite and the SDK vault."""

import hashlib
import json
import os
import stat

from client.domain.context import normalize_uuid
from client.storage.messages import MessageStorageError


class StopRepository:
    def __init__(self, root, scope):
        self.root, self.scope = root, scope
        self.directory = root / "member2-security-stops"
        self.prefix = hashlib.sha256(json.dumps([scope.server_url, scope.account_id]).encode()).hexdigest() + "-"

    def _directory(self, *, create=False):
        if not self.root.exists():
            if create:
                raise ValueError
            return False
        for part in (*reversed(self.root.parents), self.root):
            info = part.lstat()
            if not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
                raise ValueError
        if create:
            self.directory.mkdir(mode=0o700, exist_ok=True)
        try:
            info = self.directory.lstat()
        except FileNotFoundError:
            return False
        if (not stat.S_ISDIR(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400
                or os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)):
            raise ValueError
        return True

    def _name(self, record):
        routing = [record["kind"], record["local"], record["user"], record["device"]]
        return self.prefix + hashlib.sha256(json.dumps(routing).encode()).hexdigest() + ".json"

    def _read(self, path):
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or info.st_size > 16384
                or getattr(info, "st_file_attributes", 0) & 0x400
                or os.name == "posix" and (info.st_uid != os.geteuid() or info.st_mode & 0o077)):
            raise ValueError
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
        with os.fdopen(os.open(path, flags), "rb") as handle:
            if not os.path.samestat(info, os.fstat(handle.fileno())):
                raise ValueError
            record = json.loads(handle.read(16385))
        if (set(record) != {"version", "scope", "kind", "local", "user", "device", "x_ref", "e_ref"}
                or type(record["version"]) is not int or record["version"] != 1
                or record["scope"] != [self.scope.server_url, self.scope.account_id]
                or record["kind"] not in ("local", "peer", "replay") or path.name != self._name(record)):
            raise ValueError
        for field in ("local", "device", "user"):
            if normalize_uuid(record[field]) != record[field]:
                raise ValueError
        if record["kind"] == "local":
            if record["local"] != record["device"] or record["user"] != self.scope.account_id:
                raise ValueError
            if any(type(record[field]) is not str or not record[field] for field in ("x_ref", "e_ref")):
                raise ValueError
        return record

    def read(self):
        try:
            if not self._directory():
                return []
            return [self._read(path) for path in self.directory.glob(self.prefix + "*.json")]
        except (OSError, ValueError, TypeError, KeyError):
            raise MessageStorageError("Durable stop records unavailable") from None

    def add(self, kind, local, user, device, *, identity=None, guard=lambda: None):
        record = {"version": 1, "scope": [self.scope.server_url, self.scope.account_id], "kind": kind,
                  "local": local, "user": user, "device": device,
                  "x_ref": identity.x25519_key_ref if identity else None,
                  "e_ref": identity.ed25519_key_ref if identity else None}
        try:
            self._directory(create=True)
            path = self.directory / self._name(record)
            guard()
            flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
            try:
                descriptor = os.open(path, flags, 0o600)
            except FileExistsError:
                if self._read(path) != record:
                    raise ValueError
                return
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(json.dumps(record, sort_keys=True).encode("utf-8"))
                handle.flush()
                os.fsync(handle.fileno())
            if os.name == "posix":
                descriptor = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
        except (OSError, ValueError, TypeError, KeyError):
            raise MessageStorageError("Durable stop record could not be saved") from None
