"""Local filesystem BackupStorage adapter with atomic writes and path safety."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

from client.recovery.errors import BackupLimitError, BackupStorageError


class LocalFileBackupStorage:
    """Stores encrypted backup envelopes safely under a fixed root directory."""

    def __init__(self, base_dir: Path | str) -> None:
        self._base_dir = Path(base_dir).resolve()
        self._base_dir.mkdir(parents=True, exist_ok=True)

    @property
    def base_dir(self) -> Path:
        return self._base_dir

    def resolve_safe_path(self, backup_ref: str) -> Path:
        """Resolve backup_ref within base_dir, rejecting path traversal or absolute paths."""
        if not isinstance(backup_ref, str) or not backup_ref.strip():
            raise BackupStorageError("backup_ref must be a non-empty relative path")
        if "\x00" in backup_ref:
            raise BackupStorageError("backup_ref contains NUL byte")

        raw_path = Path(backup_ref)
        if raw_path.is_absolute() or raw_path.drive:
            raise BackupStorageError("backup_ref must be relative to backup storage root")
        if any(part in ("", ".", "..") for part in raw_path.parts):
            raise BackupStorageError("backup_ref must not contain traversal or empty path segments")

        resolved = (self._base_dir / raw_path).resolve()
        try:
            resolved.relative_to(self._base_dir)
        except ValueError as exc:
            raise BackupStorageError("backup_ref escapes storage root") from exc

        if resolved == self._base_dir:
            raise BackupStorageError("backup_ref must name a file, not the storage root")
        return resolved

    def _replace_file(self, temp_path: Path, target_path: Path) -> None:
        os.replace(temp_path, target_path)

    def write_atomic(self, backup_ref: str, data: bytes) -> str:
        """Write data to a same-directory temporary file and atomically replace target."""
        if not isinstance(data, (bytes, bytearray)):
            raise BackupStorageError("Backup data must be bytes")
        target = self.resolve_safe_path(backup_ref)
        target.parent.mkdir(parents=True, exist_ok=True)

        temp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=target.parent,
                prefix=".backup_tmp_",
                suffix=".tmp",
                delete=False,
            ) as handle:
                temp_path = Path(handle.name)
                handle.write(bytes(data))
                handle.flush()
                os.fsync(handle.fileno())
            self._replace_file(temp_path, target)
            temp_path = None
        except BackupStorageError:
            raise
        except OSError as exc:
            raise BackupStorageError(f"Failed to write backup file atomically: {exc}") from exc
        except Exception as exc:
            raise BackupStorageError(f"Unexpected backup write failure: {exc}") from exc
        finally:
            if temp_path is not None and temp_path.exists():
                try:
                    temp_path.unlink()
                except OSError:
                    pass
        return backup_ref

    def read_bytes(self, backup_ref: str, *, max_bytes: int | None = None) -> bytes:
        """Read backup bytes, enforcing max_bytes before and during reading."""
        target = self.resolve_safe_path(backup_ref)
        if not target.is_file():
            raise BackupStorageError(f"Backup file does not exist: {backup_ref}")

        try:
            size = target.stat().st_size
            if max_bytes is not None and size > max_bytes:
                raise BackupLimitError(
                    f"Backup file size {size} bytes exceeds max_backup_bytes ({max_bytes})"
                )
            with target.open("rb") as handle:
                if max_bytes is None:
                    data = handle.read()
                else:
                    data = handle.read(max_bytes + 1)
                    if len(data) > max_bytes:
                        raise BackupLimitError(
                            f"Backup file size exceeds max_backup_bytes ({max_bytes})"
                        )
            return data
        except BackupLimitError:
            raise
        except OSError as exc:
            raise BackupStorageError(f"Failed to read backup file: {exc}") from exc

    def exists(self, backup_ref: str) -> bool:
        """Return True iff backup_ref safely resolves to an existing regular file."""
        target = self.resolve_safe_path(backup_ref)
        return target.is_file()
