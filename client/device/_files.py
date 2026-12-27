"""Local filesystem transactions under an existing, trusted application directory."""

import hashlib
import json
import os
import stat
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path

from client.device._container import MAX_SIZE, CorruptKeys, MissingKeys
from client.device.identity import DeviceError, validate_scope


def _inspect(path, *, directory=False, private=True):
    info = path.lstat()
    if getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise DeviceError("Reparse points are not allowed")
    if not (stat.S_ISDIR if directory else stat.S_ISREG)(info.st_mode):
        raise DeviceError("Unexpected storage path type")
    if not directory and info.st_nlink != 1:
        raise DeviceError("Linked key file")
    if private and os.name == "nt":
        from client.device._windows import _private_acl
        _private_acl(path)
    if private and os.name == "posix":
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise DeviceError("Unsafe storage permissions")
    return info


def _directory(root, scope, *, trust=False):
    validate_scope(scope)
    root = Path(root)
    if not root.is_absolute() or ".." in root.parts:
        raise DeviceError("Invalid storage root")
    for part in (*reversed(root.parents), root):
        _inspect(part, directory=True, private=False)
    if os.name == "nt" and (sys.version_info < (3, 13) or root.drive.startswith("\\\\")):
        raise DeviceError("Private local directory support required")
    encoded = json.dumps([scope.server_url, scope.account_id], separators=(",", ":")).encode()
    prefix = "trust-" if trust else "device-"
    return root / (prefix + hashlib.sha256(encoded).hexdigest())


@contextmanager
def _locked_file(path, create):
    flags = os.O_RDWR | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    if create:
        flags |= os.O_CREAT | os.O_EXCL
    else:
        _inspect(path)
    with os.fdopen(os.open(path, flags, 0o600), "r+b") as handle:
        if not os.path.samestat(_inspect(path), os.fstat(handle.fileno())):
            raise DeviceError("Storage lock changed")
        if os.name == "nt":
            import msvcrt
            msvcrt.locking(handle.fileno(), msvcrt.LK_LOCK, 1)
        else:
            import fcntl
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX)
        # Closing the descriptor also releases the OS lock on exceptional exits.
        yield


def _read(path, *, limit=MAX_SIZE):
    try:
        info = _inspect(path)
        with os.fdopen(os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                               | getattr(os, "O_BINARY", 0)), "rb") as handle:
            if not os.path.samestat(info, os.fstat(handle.fileno())):
                raise DeviceError("Key file changed")
            blob = handle.read(limit + 1)
    except FileNotFoundError:
        raise MissingKeys("Device key file missing") from None
    if not blob or len(blob) > limit:
        raise CorruptKeys("Invalid key file size")
    return blob


def _write(path, blob, *, create=False, limit=MAX_SIZE, guard=None):
    if not blob or len(blob) > limit:
        raise CorruptKeys("Invalid key file size")
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as handle:
            _inspect(temporary)
            handle.write(blob)
            handle.flush()
            os.fsync(handle.fileno())
        _inspect(temporary)
        if create:
            # The directory was created exclusively for this transaction.
            try:
                path.lstat()
            except FileNotFoundError:
                pass
            else:
                raise DeviceError("Device key file exists")
        else:
            _inspect(path)
        if guard is not None:
            guard()
        os.replace(temporary, path)
        if os.name == "posix":
            descriptor = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(descriptor)
            finally:
                os.close(descriptor)
    finally:
        temporary.unlink(missing_ok=True)


@contextmanager
def _transaction(root, scope, *, create=False, trust=False):
    try:
        directory = _directory(root, scope, trust=trust)
        if create:
            # 0700 also requests a private Windows ACL on Python 3.13+.
            directory.mkdir(mode=0o700)
        else:
            try:
                _inspect(directory, directory=True)
            except FileNotFoundError:
                yield None
                return
        _inspect(directory, directory=True)
        with _locked_file(directory / "lock", create):
            yield directory / ("trust.v1" if trust else "keys.v1")
    except FileExistsError:
        raise DeviceError("Device storage already exists") from None
    except FileNotFoundError:
        raise MissingKeys("Device storage incomplete") from None
    except OSError:
        raise DeviceError("Device storage unavailable") from None
