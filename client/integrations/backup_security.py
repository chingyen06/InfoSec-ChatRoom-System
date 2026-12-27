"""P2 handoff to a Member 3 provider for dedicated, existing backup keys.

The provider chooses keys for the complete server/account/device context;
P4's owner UUID alone cannot distinguish identical accounts on different servers.
It must validate device authorization and never substitute chat Session Keys or
generate replacement keys for old backups. No default/demo provider is installed.
Returned P4 key-provider methods execute on a background storage thread and
must not access Tk. Keys never become application result/UI fields.
"""

from typing import Protocol

from client.application.context import ContextStamp
from client.recovery.interfaces import BackupKeyProvider


class BackupSecurityProvider(Protocol):
    async def backup_keys(self, context: ContextStamp) -> BackupKeyProvider | None: ...


class ManagedBackupSecurityProvider(BackupSecurityProvider, Protocol):
    """Separate explicit provisioning and rotation from read-only recovery."""

    async def restore_keys(self, context: ContextStamp) -> BackupKeyProvider | None: ...

    async def provision(self, context: ContextStamp) -> str: ...

    async def rotate(self, context: ContextStamp, active_id: str) -> str: ...
