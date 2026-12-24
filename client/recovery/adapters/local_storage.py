"""Local filesystem BackupStorage adapter with atomic writes and path safety."""

from __future__ import annotations

import os
import re
import stat
import tempfile
from collections.abc import Callable
from pathlib import Path

from client.recovery.errors import BackupLimitError, BackupStorageError

# backup_ref is a single flat file name (no sub-directories). A strict whitelist is used
# instead of a traversal blacklist because Windows silently aliases many spellings of the
# same file ("x.enc.", "x.enc ", "X.ENC", "x.enc::$DATA"), exposes NTFS alternate data
# streams ("x.enc:hidden"), and treats device names ("NUL", "COM1") specially.
#  - lowercase only        -> no case aliasing between Windows and POSIX
#  - no leading "."        -> no ".", "..", "...", hidden files, or clashes with temp files
#  - no trailing "."       -> no Win32 trailing-dot stripping
#  - no "/", "\\", ":"     -> no sub-directories, drives, UNC, or alternate data streams
_BACKUP_REF_PATTERN = re.compile(r"[a-z0-9_-][a-z0-9._-]{0,127}")
_WINDOWS_RESERVED_STEMS = frozenset(
    {"con", "prn", "aux", "nul", "conin$", "conout$", "clock$"}
    | {f"com{i}" for i in range(10)}
    | {f"lpt{i}" for i in range(10)}
)
_TEMP_PREFIX = ".backup_tmp_"
_NONBLOCK_FLAG = getattr(os, "O_NONBLOCK", 0)
_OPEN_FLAGS = (
    os.O_RDONLY
    | getattr(os, "O_BINARY", 0)
    | getattr(os, "O_NOFOLLOW", 0)
    | getattr(os, "O_NOCTTY", 0)
    | _NONBLOCK_FLAG
)


def _require_plain_file(st: os.stat_result, backup_ref: str) -> None:
    """Reject anything but a regular file with exactly one hard link."""
    if not stat.S_ISREG(st.st_mode):
        # Symlinks, junctions, directories, FIFOs, devices, etc.
        raise BackupStorageError(f"Backup ref is not a regular file: {backup_ref}")
    if st.st_nlink != 1:
        # A hard link planted under base_dir could otherwise expose a file stored elsewhere
        # on the same volume. write_atomic always produces a fresh single-link file.
        raise BackupStorageError(f"Backup ref has multiple hard links: {backup_ref}")


def validate_backup_ref(backup_ref: object) -> str:
    """Return backup_ref unchanged if it is a safe flat file name, else raise BackupStorageError."""
    if not isinstance(backup_ref, str) or not backup_ref:
        raise BackupStorageError("backup_ref must be a non-empty file name")
    if not _BACKUP_REF_PATTERN.fullmatch(backup_ref):
        raise BackupStorageError(
            "backup_ref must be a single lowercase file name of 1-128 characters "
            "[a-z0-9._-], must not start with '.', and must not contain path separators"
        )
    if backup_ref.endswith("."):
        raise BackupStorageError("backup_ref must not end with '.'")
    if backup_ref.split(".", 1)[0] in _WINDOWS_RESERVED_STEMS:
        raise BackupStorageError("backup_ref must not use a reserved Windows device name")
    return backup_ref


class LocalFileBackupStorage:
    """Stores encrypted backup envelopes safely as flat files under a fixed root directory."""

    def __init__(self, base_dir: Path | str, *, commit_guard: Callable[[], None] | None = None) -> None:
        self._commit_guard = commit_guard
        try:
            self._base_dir = Path(base_dir).resolve()
            self._base_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise BackupStorageError(f"Failed to prepare backup storage directory: {exc}") from exc
        if not self._base_dir.is_dir():
            raise BackupStorageError("Backup storage root is not a directory")

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def resolve_safe_path(self, backup_ref: str) -> Path:
        """Map a validated flat backup_ref to its path directly inside base_dir.

        No filesystem resolution happens here: the name contains no separators, so the
        result is always an immediate child of base_dir. Symlinks / junctions placed at that
        name are rejected at use time (see read_bytes / exists), not here, to avoid a
        check-then-use race on a resolved path.
        """
        return self._base_dir / validate_backup_ref(backup_ref)

    def _replace_file(self, temp_path: Path, target_path: Path) -> None:
        os.replace(temp_path, target_path)

    def write_atomic(self, backup_ref: str, data: bytes) -> str:
        """Write data to a same-directory temporary file and atomically replace target.

        os.replace renames over the directory entry itself; if an attacker planted a symlink
        at the target name, the link is replaced rather than followed.
        """
        if not isinstance(data, (bytes, bytearray)):
            raise BackupStorageError("Backup data must be bytes")
        target = self.resolve_safe_path(backup_ref)

        temp_path: Path | None = None
        try:
            # Re-create the root if it was removed after construction (refs are flat, so
            # only base_dir itself is ever created here).
            self._base_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=self._base_dir,
                prefix=_TEMP_PREFIX,
                suffix=".tmp",
                delete=False,
            ) as handle:
                temp_path = Path(handle.name)
                handle.write(bytes(data))
                handle.flush()
                os.fsync(handle.fileno())
            if self._commit_guard is not None:
                self._commit_guard()
            self._replace_file(temp_path, target)
            temp_path = None
        except BackupStorageError:
            raise
        except OSError as exc:
            raise BackupStorageError(f"Failed to write backup file atomically: {exc}") from exc
        except Exception as exc:
            raise BackupStorageError(f"Unexpected backup write failure: {exc}") from exc
        finally:
            if temp_path is not None:
                try:
                    temp_path.unlink(missing_ok=True)
                except OSError:
                    pass
        return backup_ref

    def read_bytes(self, backup_ref: str, *, max_bytes: int | None = None) -> bytes:
        """Read backup bytes from a regular, singly-linked file, enforcing max_bytes."""
        target = self.resolve_safe_path(backup_ref)
        try:
            pre = os.lstat(target)
        except FileNotFoundError as exc:
            raise BackupStorageError(f"Backup file does not exist: {backup_ref}") from exc
        except OSError as exc:
            raise BackupStorageError(f"Failed to stat backup file: {exc}") from exc
        _require_plain_file(pre, backup_ref)

        try:
            # O_NONBLOCK: if the entry is swapped for a FIFO after lstat (POSIX), open() must
            # not block forever before the fstat/samestat check below can reject it.
            fd = os.open(target, _OPEN_FLAGS)
        except FileNotFoundError as exc:
            raise BackupStorageError(f"Backup file does not exist: {backup_ref}") from exc
        except OSError as exc:
            raise BackupStorageError(f"Failed to open backup file: {exc}") from exc

        try:
            with os.fdopen(fd, "rb") as handle:
                opened = os.fstat(handle.fileno())
                # Detect the entry being swapped (symlink, FIFO, other file) between lstat
                # and open.
                if not os.path.samestat(pre, opened):
                    raise BackupStorageError(
                        f"Backup file changed while being opened: {backup_ref}"
                    )
                _require_plain_file(opened, backup_ref)
                if _NONBLOCK_FLAG:
                    os.set_blocking(handle.fileno(), True)
                size = opened.st_size
                if max_bytes is not None and size > max_bytes:
                    raise BackupLimitError(
                        f"Backup file size {size} bytes exceeds max_backup_bytes ({max_bytes})"
                    )
                if max_bytes is None:
                    data = handle.read()
                else:
                    data = handle.read(max_bytes + 1)
                    if len(data) > max_bytes:
                        raise BackupLimitError(
                            f"Backup file size exceeds max_backup_bytes ({max_bytes})"
                        )
            return data
        except (BackupLimitError, BackupStorageError):
            raise
        except OSError as exc:
            raise BackupStorageError(f"Failed to read backup file: {exc}") from exc

    def exists(self, backup_ref: str) -> bool:
        """Return True iff backup_ref names an existing regular, singly-linked file.

        Symlinks, junctions, directories and hard-linked files do not count. Raises
        BackupStorageError if backup_ref itself is not a valid backup name.
        """
        target = self.resolve_safe_path(backup_ref)
        try:
            st = os.lstat(target)
            return stat.S_ISREG(st.st_mode) and st.st_nlink == 1
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise BackupStorageError(f"Failed to stat backup file: {exc}") from exc
