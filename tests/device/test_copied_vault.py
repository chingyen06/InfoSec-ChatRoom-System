"""T6/T9. A copied synthetic profile still needs both independent unlock inputs."""

import asyncio
import os
import shutil
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest

from client.device.archive_keys import ArchiveError, open_archive
from client.device.backup_provider import DeviceBackupSecurityProvider
from client.device.secure import LockedKeys
from client.integrations.device_keys import DeviceKeyAccess
from tests.device.recovery_contract import packets
from tests.device.test_backup_provider import session


def test_copied_vault_requires_separate_unlocks(session, vault_root):
    security, access, ctx, secret, identity, _ = session
    asyncio.run(security.provision(ctx))
    archive_secret = os.urandom(32)
    original = open_archive(access, ctx, archive_secret, "create", lambda: access.is_unlocked(ctx))
    archive_id = original.active
    original.close()
    access.clear()

    with TemporaryDirectory() as directory:
        root = Path(directory) / "copy"
        shutil.copytree(vault_root, root)
        replica = DeviceKeyAccess(root)
        backup = DeviceBackupSecurityProvider(replica, authorized=replica.is_unlocked)

        def contents():
            return {file.relative_to(root): file.read_bytes() for file in root.rglob("*.v1")}

        before = contents()
        assert {p.name for p in before} == {"keys.v1", "archive.v1", "backup.v1"}
        for candidate in (None, os.urandom(32), archive_secret):
            if candidate is not None:
                replica.unlock(ctx, candidate)
            with pytest.raises(LockedKeys):
                asyncio.run(replica.load_identity(ctx.scope))
            assert asyncio.run(backup.restore_keys(ctx)) is None
            with pytest.raises(ArchiveError):
                open_archive(replica, ctx, archive_secret, "read", lambda: replica.is_unlocked(ctx))
            assert contents() == before

        replica.unlock(ctx, secret)
        assert asyncio.run(replica.load_identity(ctx.scope)) == identity
        assert asyncio.run(backup.restore_keys(ctx)) is not None
        with pytest.raises(ArchiveError):
            open_archive(replica, ctx, secret, "read", lambda: replica.is_unlocked(ctx))
        grant = open_archive(replica, ctx, archive_secret, "read", lambda: replica.is_unlocked(ctx))
        assert grant.active == archive_id
        replica.clear()
        with pytest.raises(ArchiveError):
            grant.check()
        assert contents() == before
